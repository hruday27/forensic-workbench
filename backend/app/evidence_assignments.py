from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, EmailStr, StrictBool
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Administrator
from .cases import assigned_uploads, no_store, owner_restrictions
from .database import DatabaseSession
from .models import EvidenceAssignment, EvidenceUpload, Investigation, InvestigationMember, Role, RoleName, User


router = APIRouter(prefix="/api/admin/cases", tags=["Administration"], dependencies=[Depends(no_store)])
PageSize = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]


class AssignmentCase(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    reference: str
    title: str
    owner_email: EmailStr


class AssignmentChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    assigned: StrictBool


class AssignmentFile(BaseModel):
    id: UUID
    filename: str
    artifact_type: str
    assigned: bool


class AssignmentPage(BaseModel):
    investigator: str
    active: bool
    full_access: bool
    is_owner: bool
    items: list[AssignmentFile]
    more: bool


def assignment_target(session: Session, case_id: UUID, email: str) -> tuple[User, bool]:
    case = session.get(Investigation, case_id)
    if case is None:
        raise HTTPException(404, "Case not found.")
    investigator = session.scalar(select(User).where(
        User.email == email.lower(), User.roles.any(Role.name == RoleName.INVESTIGATOR),
    ))
    if investigator is None:
        raise HTTPException(404, "No investigator account matches that email.")
    return investigator, investigator.id == case.created_by


@router.get("", response_model=list[AssignmentCase])
def assignment_cases(
    _admin: Administrator, session: DatabaseSession,
    q: Annotated[str, Query(max_length=160)] = "", limit: PageSize = 25, offset: Offset = 0,
):
    query = select(Investigation, User.email).join(User, User.id == Investigation.created_by)
    if term := q.strip():
        matches = [Investigation.title.icontains(term, autoescape=True)]
        number = term.upper().removeprefix("INV-")
        if number.isascii() and number.isdigit() and len(number) <= 18:
            matches.append(Investigation.number == int(number))
        query = query.where(or_(*matches))
    rows = session.execute(query.order_by(Investigation.number.desc()).offset(offset).limit(limit))
    return [
        AssignmentCase(id=case.id, reference=case.reference, title=case.title, owner_email=email)
        for case, email in rows
    ]


@router.get("/{case_id}/assignments", response_model=AssignmentPage)
def assignment_files(
    case_id: UUID, email: EmailStr, _admin: Administrator, session: DatabaseSession,
    limit: PageSize = 15, offset: Offset = 0,
) -> AssignmentPage:
    investigator, is_owner = assignment_target(session, case_id, email)
    member = session.get(InvestigationMember, (case_id, investigator.id), with_for_update={"read": True})
    full_access = member is not None and member.access_version == 0
    if is_owner:
        full_access = not session.scalar(select(owner_restrictions(case_id)))
    assigned = EvidenceUpload.owner_access_enabled if is_owner else assigned_uploads(investigator.id)
    rows = session.execute(select(
        EvidenceUpload.id, EvidenceUpload.filename, EvidenceUpload.artifact_type,
        assigned.label("assigned"),
    ).where(EvidenceUpload.investigation_id == case_id)
        .order_by(EvidenceUpload.created_at.desc(), EvidenceUpload.id.desc())
        .offset(offset).limit(limit + 1)).mappings().all()
    return AssignmentPage(
        investigator=investigator.display_name, active=investigator.is_active,
        full_access=full_access, is_owner=is_owner,
        items=[AssignmentFile.model_validate(row) for row in rows[:limit]], more=len(rows) > limit,
    )


@router.put("/{case_id}/assignments/{upload_id}", response_model=AssignmentFile)
def change_assignment(
    case_id: UUID, upload_id: UUID, change: AssignmentChange, admin: Administrator, session: DatabaseSession,
) -> AssignmentFile:
    investigator, is_owner = assignment_target(session, case_id, change.email)
    if change.assigned and not investigator.is_active:
        raise HTTPException(409, "Activate this investigator before assigning files.")
    if change.assigned and not is_owner:
        session.execute(insert(InvestigationMember).values(
            investigation_id=case_id, user_id=investigator.id, access_version=1,
        ).on_conflict_do_nothing())
    member = session.get(InvestigationMember, (case_id, investigator.id), with_for_update=True)
    upload = session.scalar(select(EvidenceUpload).where(
        EvidenceUpload.id == upload_id, EvidenceUpload.investigation_id == case_id,
    ))
    if upload is None:
        raise HTTPException(404, "Evidence upload not found in this case.")
    if is_owner and member is None:
        raise HTTPException(409, "The case owner has no active case membership.")
    if is_owner:
        changed = upload.owner_access_enabled != change.assigned
        if changed:
            upload.owner_access_enabled = change.assigned
            member.access_version += 1
    else:
        assignment = session.get(EvidenceAssignment, (upload_id, investigator.id)) if member else None
        changed = change.assigned != (assignment is not None)
        if changed and change.assigned:
            session.add(EvidenceAssignment(upload_id=upload_id, user_id=investigator.id))
            if member.access_version == 0:
                member.access_version = 1
        elif changed:
            session.delete(assignment)
            member.access_version += 1
    if changed:
        audit_event(
            session, "evidence.assign" if change.assigned else "evidence.revoke", "allowed", str(investigator.id),
            actor_id=admin.user.id, case_id=case_id, evidence_id=upload_id, system=True,
        )
    session.commit()
    return AssignmentFile(
        id=upload.id, filename=upload.filename, artifact_type=upload.artifact_type, assigned=change.assigned,
    )
