from datetime import datetime
from typing import Annotated
from urllib.parse import quote
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Authenticated, Principal, authenticated_principal, bearer_scheme
from .cases import no_store, require_case
from .database import DatabaseSession
from .evidence import record_verification, scoped_upload
from .evidence_integrity import recover_original
from .models import EvidenceAccessEvent, EvidencePayload, EvidenceUpload, Investigation, RoleName


router = APIRouter(
    prefix="/api/cases/{case_id}/evidence/{upload_id}",
    tags=["Original evidence access"],
    dependencies=[Depends(no_store)],
)
Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)]


class PermissionChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


class AccessEventView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    action: str
    outcome: str
    reason: str
    created_at: datetime


class OriginalAccessView(BaseModel):
    enabled: bool
    can_manage: bool
    can_request: bool
    recent_events: list[AccessEventView]


def investigator(principal: Principal) -> bool:
    return any(role.name == RoleName.INVESTIGATOR for role in principal.user.roles)


def access_view(session: Session, case: Investigation, upload: EvidenceUpload, principal: Principal) -> OriginalAccessView:
    can_request = investigator(principal)
    can_manage = can_request and case.created_by == principal.user.id
    query = select(EvidenceAccessEvent).where(
        EvidenceAccessEvent.case_id == case.id, EvidenceAccessEvent.upload_id == upload.id,
    )
    if not can_manage:
        query = query.where(EvidenceAccessEvent.actor_id == principal.user.id)
    events = session.scalars(query.order_by(EvidenceAccessEvent.created_at.desc(), EvidenceAccessEvent.id.desc()).limit(8))
    return OriginalAccessView(
        enabled=upload.original_access_enabled, can_manage=can_manage, can_request=can_request,
        recent_events=[AccessEventView.model_validate(event) for event in events],
    )


def event(case_id: UUID, upload_id: UUID, actor_id: UUID | None, action: str, outcome: str, reason: str) -> EvidenceAccessEvent:
    return EvidenceAccessEvent(
        case_id=case_id, upload_id=upload_id, actor_id=actor_id, action=action, outcome=outcome, reason=reason,
    )


def log_access(
    session: Session, case_id: UUID, upload_id: UUID, actor_id: UUID | None,
    action: str, outcome: str, reason: str, *, system: bool = False,
) -> None:
    session.add(event(case_id, upload_id, actor_id, action, outcome, reason))
    audit_event(session, f"original.{action}", outcome, reason, actor_id=actor_id,
                case_id=case_id, evidence_id=upload_id, system=system)


def authenticated_target(
    session: Session, case_id: UUID, upload_id: UUID, credentials: HTTPAuthorizationCredentials | None, action: str,
) -> tuple[Principal, Investigation, EvidenceUpload]:
    actor_id = None
    try:
        principal = authenticated_principal(session, credentials)
        actor_id = principal.user.id
        case = require_case(session, case_id, actor_id)
        upload = scoped_upload(session, case_id, upload_id, actor_id, lock=True)
    except HTTPException as error:
        if error.status_code in (401, 404):
            reason = "authentication_required" if error.status_code == 401 else "target_not_accessible"
            log_access(session, case_id, upload_id, actor_id, action, "denied", reason, system=True)
            session.commit()
            error.headers = {**(error.headers or {}), "Cache-Control": "no-store"}
        raise
    return principal, case, upload


@router.get("/original-access", response_model=OriginalAccessView)
def read_access(case_id: UUID, upload_id: UUID, principal: Authenticated, session: DatabaseSession) -> OriginalAccessView:
    case = require_case(session, case_id, principal.user.id)
    upload = scoped_upload(session, case_id, upload_id, principal.user.id, lock=False)
    return access_view(session, case, upload, principal)


@router.put("/original-access", response_model=OriginalAccessView)
def change_access(
    case_id: UUID, upload_id: UUID, change: PermissionChange, credentials: Credentials, session: DatabaseSession,
) -> OriginalAccessView:
    action = "permission_change"
    principal, case, upload = authenticated_target(session, case_id, upload_id, credentials, action)
    actor_id = principal.user.id
    if not investigator(principal) or case.created_by != actor_id:
        log_access(session, case_id, upload_id, actor_id, action, "denied", "owner_required")
        session.commit()
        raise HTTPException(403, "Only the case-owning investigator can change this permission.", headers={"Cache-Control": "no-store"})
    if upload.original_access_enabled != change.enabled:
        upload.original_access_enabled = change.enabled
        log_access(session, case_id, upload_id, actor_id, action, "allowed", "enabled" if change.enabled else "disabled")
    session.commit()
    return access_view(session, case, upload, principal)


@router.post("/original", response_class=Response, responses={200: {"content": {
    "application/octet-stream": {"schema": {"type": "string", "format": "binary"}},
}}})
def disclose_original(case_id: UUID, upload_id: UUID, credentials: Credentials, session: DatabaseSession) -> Response:
    action = "download"
    principal, _, upload = authenticated_target(session, case_id, upload_id, credentials, action)
    actor_id = principal.user.id
    if not investigator(principal) or not upload.original_access_enabled:
        allowed_role = investigator(principal)
        reason = "permission_disabled" if allowed_role else "investigator_required"
        log_access(session, case_id, upload_id, actor_id, action, "denied", reason)
        session.commit()
        detail = "Original downloads are restricted for this upload." if allowed_role else "An investigator role is required."
        raise HTTPException(403, detail, headers={"Cache-Control": "no-store"})

    recovery = recover_original(upload, session.get(EvidencePayload, upload_id))
    record_verification(session, upload_id, actor_id, recovery)
    content = recovery.content
    log_access(session, case_id, upload_id, actor_id, action, "allowed" if content is not None else "failed", recovery.reason)
    session.commit()
    if content is None:
        code = 409 if recovery.status == "failed" else 503
        detail = "Original download blocked by a failed integrity check." if code == 409 else "The stored original could not be recovered."
        raise HTTPException(code, detail, headers={"Cache-Control": "no-store"})
    return Response(content, media_type="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(upload.filename, safe='')}",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })
