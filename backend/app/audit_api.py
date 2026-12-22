from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit_chain import SYSTEM_SCOPE, verify_chain
from .auth import Administrator, Authenticated
from .cases import no_store, require_full_case
from .database import DatabaseSession
from .models import AuditEvent


router = APIRouter(tags=["Audit trail"], dependencies=[Depends(no_store)])
PageSize = Annotated[int, Query(ge=1, le=100)]
Before = Annotated[int | None, Query(ge=1)]


class AuditRow(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    sequence: int
    actor_id: UUID | None
    case_id: UUID | None
    evidence_id: UUID | None
    action: str
    outcome: str
    reason: str
    created_at: datetime
    entry_hash: str
    previous_hash: str


class ChainCheck(BaseModel):
    intact: bool
    checked: int
    first_problem: int | None


def rows(session: Session, scope: str, limit: int, before: int | None):
    query = select(AuditEvent).where(AuditEvent.scope == scope)
    if before is not None:
        query = query.where(AuditEvent.sequence < before)
    return session.scalars(query.order_by(AuditEvent.sequence.desc()).limit(limit)).all()


def chain_check(session: Session, scope: str) -> ChainCheck:
    intact, checked, first_problem = verify_chain(session, scope)
    return ChainCheck(intact=intact, checked=checked, first_problem=first_problem)


@router.get("/api/cases/{case_id}/audit", response_model=list[AuditRow])
def case_audit(case_id: UUID, principal: Authenticated, session: DatabaseSession, limit: PageSize = 25, before: Before = None):
    require_full_case(session, case_id, principal.user.id)
    return rows(session, str(case_id), limit, before)


@router.get("/api/cases/{case_id}/audit/verify", response_model=ChainCheck)
def verify_case_audit(case_id: UUID, principal: Authenticated, session: DatabaseSession):
    require_full_case(session, case_id, principal.user.id)
    return chain_check(session, str(case_id))


@router.get("/api/admin/audit", response_model=list[AuditRow])
def system_audit(_principal: Administrator, session: DatabaseSession, limit: PageSize = 25, before: Before = None):
    return rows(session, SYSTEM_SCOPE, limit, before)


@router.get("/api/admin/audit/verify", response_model=ChainCheck)
def verify_system_audit(_principal: Administrator, session: DatabaseSession):
    return chain_check(session, SYSTEM_SCOPE)
