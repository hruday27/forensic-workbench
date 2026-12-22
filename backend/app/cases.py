from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, case as sql_case, func, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from .audit_chain import audit_event
from .auth import Authenticated
from .database import DatabaseSession
from .models import (
    CaseStatus, EvidenceAssignment, EvidenceUpload, Investigation, InvestigationEvent, InvestigationMember, RoleName, User,
)


def no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(prefix="/api/cases", tags=["Investigations"], dependencies=[Depends(no_store)])


class CaseFields(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=160)
    description: str = Field(max_length=4000)
    status: CaseStatus


class CaseUpdate(CaseFields):
    version: int = Field(gt=0, strict=True)


class CaseView(CaseFields):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    reference: str
    version: int
    created_at: datetime
    updated_at: datetime


class CaseList(BaseModel):
    items: list[CaseView]
    total: int


class CaseDetails(CaseView):
    assigned_only: bool | None = None
    owner_restricted: bool | None = None
    access_version: int | None = None


class ActivityView(BaseModel):
    id: UUID
    kind: Literal["created", "updated", "evidence_uploaded"]
    actor: str
    changed_fields: list[str]
    previous_status: CaseStatus | None
    new_status: CaseStatus | None
    created_at: datetime


def owned_cases(user_id: UUID):
    return select(Investigation.id).where(Investigation.created_by == user_id)


def member_cases(user_id: UUID):
    assigned = (
        select(EvidenceAssignment.upload_id).join(EvidenceUpload, EvidenceUpload.id == EvidenceAssignment.upload_id)
        .where(EvidenceAssignment.user_id == user_id, EvidenceUpload.investigation_id == InvestigationMember.investigation_id)
        .correlate(InvestigationMember).exists()
    )
    return select(InvestigationMember.investigation_id).where(
        InvestigationMember.user_id == user_id,
        or_(InvestigationMember.access_version == 0, InvestigationMember.investigation_id.in_(owned_cases(user_id)), assigned),
    )


def full_member_cases(user_id: UUID):
    return select(InvestigationMember.investigation_id).where(
        InvestigationMember.user_id == user_id, InvestigationMember.access_version == 0,
    )


def assigned_uploads(user_id: UUID):
    return EvidenceUpload.id.in_(select(EvidenceAssignment.upload_id).where(EvidenceAssignment.user_id == user_id))


def visible_uploads(user_id: UUID):
    # Owner access is independent of both reviewer grants and the original-download switch.
    return sql_case(
        (EvidenceUpload.investigation_id.in_(owned_cases(user_id)), EvidenceUpload.owner_access_enabled),
        else_=or_(EvidenceUpload.investigation_id.in_(full_member_cases(user_id)), assigned_uploads(user_id)),
    )


def owner_restrictions(case_id):
    return select(EvidenceUpload.id).where(
        EvidenceUpload.investigation_id == case_id, EvidenceUpload.owner_access_enabled.is_(False),
    ).correlate_except(EvidenceUpload).exists()


def case_access(session: Session, case_id: UUID, user_id: UUID) -> tuple[Investigation, int]:
    # Hold the member row while reading evidence so an admin change and a read have a consistent order.
    row = session.execute(
        select(Investigation, InvestigationMember.access_version)
        .join(InvestigationMember, InvestigationMember.investigation_id == Investigation.id)
        .where(Investigation.id == case_id, InvestigationMember.user_id == user_id)
        .with_for_update(read=True, of=InvestigationMember),
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "Case not found.")
    investigation, version = row
    if investigation.created_by == user_id:
        # The unrestricted scope is reusable once every file is restored. Keep the
        # stored counter increasing so a later restriction cannot reopen old snapshots.
        if version and not session.scalar(select(owner_restrictions(case_id))):
            version = 0
        return investigation, version
    if version and not session.scalar(select(select(EvidenceUpload.id).where(
        EvidenceUpload.investigation_id == case_id, assigned_uploads(user_id),
    ).exists())):
        raise HTTPException(404, "Case not found.")
    return investigation, version


def require_case(session: Session, case_id: UUID, user_id: UUID) -> Investigation:
    return case_access(session, case_id, user_id)[0]


def require_full_case(session: Session, case_id: UUID, user_id: UUID) -> Investigation:
    investigation, version = case_access(session, case_id, user_id)
    if version:
        raise HTTPException(403, "The case audit requires access to all logs.")
    return investigation


def require_case_management(session: Session, case_id: UUID, user_id: UUID) -> Investigation:
    investigation, version = case_access(session, case_id, user_id)
    if version and investigation.created_by != user_id:
        raise HTTPException(403, "This case is shared with you for review of assigned files.")
    return investigation


@router.get("", response_model=CaseList)
def list_cases(
    principal: Authenticated,
    session: DatabaseSession,
    q: Annotated[str, Query(max_length=160)] = "",
    status: CaseStatus | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CaseList:
    full_access = or_(Investigation.created_by == principal.user.id, Investigation.id.in_(full_member_cases(principal.user.id)))
    criteria = [Investigation.id.in_(member_cases(principal.user.id))]
    if status:
        criteria.append(Investigation.status == status.value)
    if search := q.strip():
        matching = [
            Investigation.title.icontains(search, autoescape=True),
            and_(full_access, Investigation.description.icontains(search, autoescape=True)),
        ]
        case_number = search.upper().removeprefix("INV-")
        if case_number.isascii() and case_number.isdigit() and len(case_number) <= 18:
            matching.append(Investigation.number == int(case_number))
        criteria.append(or_(*matching))

    total = session.scalar(select(func.count()).select_from(Investigation).where(*criteria))
    items = session.execute(
        select(Investigation, full_access).where(*criteria)
        .order_by(Investigation.updated_at.desc(), Investigation.number.desc())
        .offset(offset).limit(limit)
    )
    return CaseList(items=[
        CaseView.model_validate(item) if unrestricted else CaseView.model_validate(item).model_copy(update={"description": ""})
        for item, unrestricted in items
    ], total=total or 0)


@router.post("", response_model=CaseView, status_code=201)
def create_case(payload: CaseFields, principal: Authenticated, session: DatabaseSession) -> CaseView:
    if not any(role.name == RoleName.INVESTIGATOR for role in principal.user.roles):
        raise HTTPException(403, "Investigator access is required to create a case.")

    investigation = Investigation(**payload.model_dump(mode="json"), created_by=principal.user.id)
    session.add(investigation)
    session.flush()
    session.add_all([
        InvestigationMember(investigation_id=investigation.id, user_id=principal.user.id),
        InvestigationEvent(
            investigation_id=investigation.id, actor_id=principal.user.id, kind="created",
            changed_fields=[], new_status=investigation.status,
        ),
    ])
    audit_event(session, "case.create", "allowed", "created", actor_id=principal.user.id, case_id=investigation.id)
    session.commit()
    return CaseView.model_validate(investigation)


@router.get("/{case_id}", response_model=CaseDetails, response_model_exclude_none=True)
def case_details(case_id: UUID, principal: Authenticated, session: DatabaseSession) -> CaseDetails:
    investigation, version = case_access(session, case_id, principal.user.id)
    fields = CaseView.model_validate(investigation).model_dump()
    if version and investigation.created_by == principal.user.id:
        return CaseDetails(**fields, owner_restricted=True, access_version=version)
    if version:
        fields["description"] = ""
    return CaseDetails(**fields, assigned_only=True if version else None, access_version=version or None)


@router.put("/{case_id}", response_model=CaseView)
def update_case(case_id: UUID, payload: CaseUpdate, principal: Authenticated, session: DatabaseSession) -> CaseView:
    investigation = require_case_management(session, case_id, principal.user.id)
    if investigation.version != payload.version:
        raise HTTPException(409, "This case was updated. Reload it before saving again.")

    values = payload.model_dump(mode="json", exclude={"version"})
    changes = {field: value for field, value in values.items() if getattr(investigation, field) != value}
    if not changes:
        return CaseView.model_validate(investigation)

    previous_status = investigation.status
    for field, value in changes.items():
        setattr(investigation, field, value)

    session.add(InvestigationEvent(
        investigation_id=case_id, actor_id=principal.user.id, kind="updated",
        changed_fields=list(changes),
        previous_status=previous_status if "status" in changes else None,
        new_status=changes.get("status"),
    ))
    try:
        audit_event(session, "case.update", "allowed", "updated", actor_id=principal.user.id, case_id=case_id)
        session.commit()
    except StaleDataError:
        session.rollback()
        raise HTTPException(409, "This case was updated. Reload it before saving again.") from None
    return CaseView.model_validate(investigation)


@router.get("/{case_id}/activity", response_model=list[ActivityView])
def case_activity(
    case_id: UUID,
    principal: Authenticated,
    session: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ActivityView]:
    _, version = case_access(session, case_id, principal.user.id)
    if version:
        return []
    rows = session.execute(
        select(InvestigationEvent, User.display_name).join(User, User.id == InvestigationEvent.actor_id)
        .where(InvestigationEvent.investigation_id == case_id)
        .order_by(InvestigationEvent.created_at.desc(), InvestigationEvent.id.desc()).offset(offset).limit(limit)
    )
    return [
        ActivityView(
            id=event.id, kind=event.kind, actor=actor, created_at=event.created_at,
            previous_status=event.previous_status, new_status=event.new_status, changed_fields=event.changed_fields,
        )
        for event, actor in rows
    ]
