import asyncio
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import PurePath
from typing import Annotated
from urllib.parse import unquote
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, field_serializer
from sqlalchemy import func, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from .audit_chain import audit_event
from .auth import Authenticated
from .cases import no_store, require_case, require_case_management, visible_uploads
from .database import DatabaseSession
from .evidence_crypto import seal_evidence
from .evidence_integrity import OriginalRecovery, Reason, Status, recover_original
from .preview_privacy import authorize_disclosure, protected_fields
from .evidence_keys import EvidenceKeyUnavailable, WrappingKey, active_wrapping_key, wrapping_key
from .evidence_parsing import ArtifactType, EvidenceFormatError, MAX_UPLOAD_BYTES, SUPPORTED_SUFFIXES, parse_evidence
from .models import EvidencePayload, EvidenceRecord, EvidenceUpload, EvidenceVerification, InvestigationEvent, RoleName


router = APIRouter(prefix="/api/cases/{case_id}/evidence", tags=["Evidence"], dependencies=[Depends(no_store)])


class UploadView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    filename: str
    artifact_type: ArtifactType
    format: str
    sha256: str
    byte_size: int
    record_count: int
    warning_count: int
    created_at: datetime


class UploadPage(BaseModel):
    items: list[UploadView]
    total: int


class RecordView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    position: int
    source_reference: str
    attributes: dict[str, str | int]
    warnings: list[str]


class RecordPage(BaseModel):
    items: list[RecordView]
    total: int


class VerificationView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    status: Status
    reason: Reason
    checked_at: datetime

    @field_serializer("checked_at")
    def checked_at_utc(self, value: datetime) -> datetime:
        return value.astimezone(UTC)


class ProtectionView(BaseModel):
    cipher: str = "AES-256-GCM"
    key_wrap: str = "AES-256-KW"
    stored_key_id: str | None
    active_key_id: str | None
    stored_key_available: bool


def require_upload(
    session: Session, case_id: UUID, upload_id: UUID, user_id: UUID, *, lock_for_check: bool = False,
) -> EvidenceUpload:
    require_case(session, case_id, user_id)
    return scoped_upload(session, case_id, upload_id, user_id, lock=lock_for_check)


def scoped_upload(session: Session, case_id: UUID, upload_id: UUID, user_id: UUID, *, lock: bool) -> EvidenceUpload:
    query = select(EvidenceUpload).where(
        EvidenceUpload.id == upload_id, EvidenceUpload.investigation_id == case_id, visible_uploads(user_id),
    )
    if lock:
        query = query.with_for_update(key_share=True)
    upload = session.scalar(query)
    if upload is None:
        raise HTTPException(404, "Evidence upload not found in this case.")
    return upload


def upload_name(encoded: str) -> tuple[str, str]:
    try:
        filename = unquote(encoded, errors="strict")
    except UnicodeError:
        raise HTTPException(400, "The filename is not valid UTF-8.") from None
    if not 1 <= len(filename) <= 255 or any(
        char in "/\\:" or ord(char) < 32 or 127 <= ord(char) <= 159 for char in filename
    ):
        raise HTTPException(400, "Send a filename of up to 255 characters without a directory.")
    suffix = PurePath(filename).suffix.lower().removeprefix(".")
    if suffix not in SUPPORTED_SUFFIXES:
        raise HTTPException(415, "Choose a CSV, TSV, JSON, JSONL, NDJSON, TXT or LOG file.")
    return filename, suffix


async def read_content(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            declared_size = int(declared)
        except ValueError:
            raise HTTPException(400, "Invalid upload length.") from None
        if declared_size < 1:
            raise HTTPException(400, "The uploaded file is empty.")
        if declared_size > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "The upload exceeds 5 MiB.")

    content = bytearray()
    try:
        async with asyncio.timeout(25):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "The upload exceeds 5 MiB.")
                content.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "The upload timed out.") from None
    except ClientDisconnect:
        raise HTTPException(400, "The upload ended before completion.") from None
    if not content:
        raise HTTPException(400, "The uploaded file is empty.")
    return bytes(content)


def persist_upload(
    session: Session, case_id: UUID, user_id: UUID, filename: str, suffix: str,
    artifact: ArtifactType, key: WrappingKey, content: bytes,
) -> UploadView:
    require_case_management(session, case_id, user_id)
    digest = sha256(content).hexdigest()
    if session.scalar(select(EvidenceUpload.id).where(
        EvidenceUpload.investigation_id == case_id,
        EvidenceUpload.artifact_type == artifact.value,
        EvidenceUpload.sha256 == digest,
    )) is not None:
        raise HTTPException(409, "These file contents are already uploaded under this evidence type in this case.")

    try:
        records = parse_evidence(content, suffix, artifact)
    except EvidenceFormatError as exc:
        raise HTTPException(422, str(exc)) from None

    upload_id = uuid4()
    sealed = seal_evidence(key.material, case_id, upload_id, content)
    upload = EvidenceUpload(
        id=upload_id, investigation_id=case_id, uploader_id=user_id, filename=filename, format=suffix,
        artifact_type=artifact.value, sha256=digest, byte_size=len(content),
        record_count=len(records), warning_count=sum(bool(record.warnings) for record in records),
    )
    try:
        session.add(upload)
        session.flush()
        session.add(EvidencePayload(
            upload_id=upload_id, nonce=sealed.nonce, wrapped_key=sealed.wrapped_key, ciphertext=sealed.ciphertext,
            wrapping_key_id=key.id,
        ))
        session.add(InvestigationEvent(
            investigation_id=case_id, actor_id=user_id, kind="evidence_uploaded", changed_fields=[],
        ))
        session.execute(insert(EvidenceRecord), [
            {
                "upload_id": upload_id, "position": position, "source_reference": record.source_reference,
                "attributes": record.attributes, "warnings": record.warnings,
            }
            for position, record in enumerate(records, start=1)
        ])
        audit_event(session, "evidence.upload", "allowed", "parsed_and_sealed",
                    actor_id=user_id, case_id=case_id, evidence_id=upload_id)
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) == "uq_evidence_upload_case_artifact_digest":
            raise HTTPException(409, "These file contents are already uploaded under this evidence type in this case.") from None
        raise
    return UploadView.model_validate(upload)


@router.post(
    "", status_code=201, response_model=UploadView,
    openapi_extra={"requestBody": {"required": True, "content": {"application/octet-stream": {
        "schema": {"type": "string", "format": "binary"},
    }}}},
)
async def upload_evidence(
    case_id: UUID,
    request: Request,
    principal: Authenticated,
    session: DatabaseSession,
    filename: Annotated[str, Header(alias="X-Evidence-Name", max_length=3060)],
    artifact: Annotated[ArtifactType, Header(alias="X-Evidence-Type")],
) -> UploadView:
    user_id = principal.user.id
    if not any(role.name == RoleName.INVESTIGATOR for role in principal.user.roles):
        raise HTTPException(403, "Investigator access is required to upload evidence.")
    await run_in_threadpool(require_case_management, session, case_id, user_id)
    await run_in_threadpool(session.rollback)
    name, suffix = upload_name(filename)
    try:
        key = active_wrapping_key()
    except EvidenceKeyUnavailable:
        raise HTTPException(503, "Evidence encryption is not configured.") from None
    content = await read_content(request)
    return await run_in_threadpool(persist_upload, session, case_id, user_id, name, suffix, artifact, key, content)


@router.get("", response_model=UploadPage)
def list_uploads(
    case_id: UUID, principal: Authenticated, session: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 10,
    offset: Annotated[int, Query(ge=0)] = 0,
    reveal: bool = False,
) -> UploadPage:
    require_case(session, case_id, principal.user.id)
    selected = (EvidenceUpload.investigation_id == case_id, visible_uploads(principal.user.id))
    total = session.scalar(select(func.count()).select_from(EvidenceUpload).where(*selected)) or 0
    rows = session.scalars(
        select(EvidenceUpload).where(*selected).order_by(EvidenceUpload.created_at.desc(), EvidenceUpload.id.desc())
        .offset(offset).limit(limit)
    )
    page = UploadPage(items=[UploadView.model_validate(row) for row in rows], total=total)
    if reveal:
        authorize_disclosure(session, principal, case_id, "evidence.names")
    else:
        for item in page.items:
            item.filename = f"Upload {item.id.hex[:8]}.{item.format}"
    return page


@router.get("/{upload_id}/records", response_model=RecordPage)
def evidence_records(
    case_id: UUID, upload_id: UUID, principal: Authenticated, session: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
    reveal: bool = False,
) -> RecordPage:
    upload = require_upload(session, case_id, upload_id, principal.user.id)
    latest_conclusive = session.scalar(
        select(EvidenceVerification.status).where(
            EvidenceVerification.upload_id == upload_id,
            EvidenceVerification.status.in_(("verified", "failed")),
        ).order_by(EvidenceVerification.checked_at.desc(), EvidenceVerification.id.desc()).limit(1)
    )
    if latest_conclusive == "failed":
        audit_event(session, "evidence.preview", "denied", "integrity_failed",
                    actor_id=principal.user.id, case_id=case_id, evidence_id=upload_id)
        session.commit()
        raise HTTPException(409, "The record preview is blocked because the last conclusive integrity check failed.")
    rows = session.scalars(
        select(EvidenceRecord).where(EvidenceRecord.upload_id == upload_id).order_by(EvidenceRecord.position)
        .offset(offset).limit(limit)
    )
    page = RecordPage(items=[RecordView.model_validate(row) for row in rows], total=upload.record_count)
    if reveal:
        authorize_disclosure(session, principal, case_id, "evidence.reveal", upload_id)
        return page
    for item in page.items:
        item.attributes = protected_fields(item.attributes)
    audit_event(session, "evidence.preview", "allowed", "normalized_records",
                actor_id=principal.user.id, case_id=case_id, evidence_id=upload_id)
    session.commit()
    return page


@router.post("/{upload_id}/integrity", response_model=VerificationView, status_code=201)
def check_integrity(
    case_id: UUID, upload_id: UUID, principal: Authenticated, session: DatabaseSession,
) -> VerificationView:
    upload = require_upload(session, case_id, upload_id, principal.user.id, lock_for_check=True)
    recovery = recover_original(upload, session.get(EvidencePayload, upload_id))
    result = record_verification(session, upload_id, principal.user.id, recovery)
    audit_event(session, "evidence.integrity", "allowed" if recovery.status == "verified" else "failed", recovery.reason,
                actor_id=principal.user.id, case_id=case_id, evidence_id=upload_id)
    session.commit()
    return VerificationView.model_validate(result)


def record_verification(session: Session, upload_id: UUID, actor_id: UUID, recovery: OriginalRecovery) -> EvidenceVerification:
    latest = session.scalar(select(func.max(EvidenceVerification.checked_at)).where(
        EvidenceVerification.upload_id == upload_id,
    ))
    checked_at = datetime.now(UTC)
    if latest is not None and checked_at <= latest:
        checked_at = latest + timedelta(microseconds=1)
    result = EvidenceVerification(
        upload_id=upload_id, checked_by=actor_id, status=recovery.status,
        reason=recovery.reason, checked_at=checked_at,
    )
    session.add(result)
    return result


@router.get("/{upload_id}/protection", response_model=ProtectionView)
def evidence_protection(
    case_id: UUID, upload_id: UUID, principal: Authenticated, session: DatabaseSession,
) -> ProtectionView:
    require_upload(session, case_id, upload_id, principal.user.id)
    stored_id = session.scalar(select(EvidencePayload.wrapping_key_id).where(EvidencePayload.upload_id == upload_id))
    try:
        active_id = active_wrapping_key().id
    except EvidenceKeyUnavailable:
        active_id = None
    stored_available = False
    if stored_id is not None:
        try:
            wrapping_key(stored_id)
            stored_available = True
        except EvidenceKeyUnavailable:
            pass
    return ProtectionView(stored_key_id=stored_id, active_key_id=active_id, stored_key_available=stored_available)


@router.get("/{upload_id}/integrity", response_model=list[VerificationView])
def integrity_history(
    case_id: UUID, upload_id: UUID, principal: Authenticated, session: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 5,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[VerificationView]:
    require_upload(session, case_id, upload_id, principal.user.id)
    rows = session.scalars(
        select(EvidenceVerification).where(EvidenceVerification.upload_id == upload_id)
        .order_by(EvidenceVerification.checked_at.desc(), EvidenceVerification.id.desc()).offset(offset).limit(limit)
    )
    return [VerificationView.model_validate(row) for row in rows]
