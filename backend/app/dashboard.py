from datetime import datetime
from itertools import groupby
from uuid import UUID

from fastapi import APIRouter, Depends
from neo4j.exceptions import DriverError, Neo4jError
from pydantic import BaseModel, Field
from sqlalchemy import case as sql_case, func, select

from .auth import Authenticated
from .cases import ActivityView, full_member_cases, member_cases, no_store, owner_restrictions, visible_uploads
from .database import DatabaseSession
from .graph import case_graph_key, eligible_records, latest_verification_status, signature
from .graph_store import GraphConfigurationError, dashboard_graph_totals
from .models import CaseStatus, EvidenceRecord, EvidenceUpload, Investigation, InvestigationEvent, InvestigationMember, User


router = APIRouter(tags=["Dashboard"], dependencies=[Depends(no_store)])


class CaseSummary(BaseModel):
    id: UUID
    reference: str
    title: str
    status: CaseStatus
    updated_at: datetime


class RecentActivity(ActivityView):
    case_id: UUID
    case_title: str
    case_reference: str


class GraphTotals(BaseModel):
    ready: int = 0
    pending: int = 0
    stale: int = 0
    artifacts: int = 0
    relationships: int = 0


class DashboardView(BaseModel):
    investigations: dict[CaseStatus, int]
    uploads: int
    processed_records: int
    pending_uploads: int = 0
    integrity: dict[str, int]
    graph: GraphTotals | None
    recent_cases: list[CaseSummary] = Field(default_factory=list)
    activity: list[RecentActivity] = Field(default_factory=list)


@router.get("/api/dashboard", response_model=DashboardView)
def dashboard(principal: Authenticated, session: DatabaseSession) -> DashboardView:
    user_id = principal.user.id
    membership = member_cases(user_id)
    visible = Investigation.id.in_(membership)
    unrestricted = select(Investigation.id).where(
        Investigation.id.in_(full_member_cases(user_id))
        | ((Investigation.created_by == user_id) & ~owner_restrictions(Investigation.id)),
    )
    case_counts = dict(session.execute(
        select(Investigation.status, func.count()).where(visible).group_by(Investigation.status),
    ).all())
    integrity_status = sql_case(
        (latest_verification_status(conclusive=True) == "failed", "failed"),
        else_=func.coalesce(latest_verification_status(), "unchecked"),
    ).label("integrity_status")
    evidence = session.execute(
        select(integrity_status, func.count(), func.sum(EvidenceUpload.record_count))
        .where(EvidenceUpload.investigation_id.in_(membership), visible_uploads(user_id)).group_by(integrity_status),
    ).all()
    recent_cases = session.scalars(
        select(Investigation).where(visible).order_by(Investigation.updated_at.desc(), Investigation.number.desc()).limit(5),
    ).all()
    activity = session.execute(
        select(InvestigationEvent, Investigation, User.display_name)
        .join(Investigation, Investigation.id == InvestigationEvent.investigation_id)
        .join(User, User.id == InvestigationEvent.actor_id)
        .where(Investigation.id.in_(unrestricted))
        .order_by(InvestigationEvent.created_at.desc(), InvestigationEvent.id.desc()).limit(7),
    ).all()
    eligible = session.execute(
        eligible_records(EvidenceUpload.investigation_id, EvidenceUpload.investigation_id.in_(unrestricted), EvidenceRecord.id)
        .join(InvestigationMember, InvestigationMember.investigation_id == EvidenceUpload.investigation_id)
        .where(InvestigationMember.user_id == user_id, visible_uploads(user_id))
        .order_by(EvidenceUpload.investigation_id, EvidenceRecord.id),
    )
    revisions = [
        {"key": case_graph_key(case_id, None if full_access else user_id),
         "revision": signature(record_id for _, _, record_id in records)[0]}
        for (case_id, full_access), records in groupby(eligible, key=lambda row: (row[0], row[1]))
    ]
    graph = GraphTotals()
    if revisions:
        try:
            graph = GraphTotals.model_validate(dashboard_graph_totals(revisions))
        except (DriverError, Neo4jError, GraphConfigurationError):
            graph = None
    return DashboardView(
        investigations={status: case_counts.get(status, 0) for status in CaseStatus},
        uploads=sum(count for _, count, _ in evidence),
        processed_records=sum(count for _, _, count in evidence),
        integrity={status: count for status, count, _ in evidence},
        graph=graph,
        recent_cases=[CaseSummary(id=case.id, reference=case.reference, title=case.title,
                                  status=case.status, updated_at=case.updated_at) for case in recent_cases],
        activity=[RecentActivity(
            id=event.id, kind=event.kind, actor=actor, created_at=event.created_at,
            changed_fields=event.changed_fields, previous_status=event.previous_status, new_status=event.new_status,
            case_id=case.id, case_title=case.title, case_reference=case.reference,
        ) for event, case, actor in activity],
    )
