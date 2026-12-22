from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Authenticated, Principal
from .cases import case_access, no_store, visible_uploads
from .database import DatabaseSession
from .graph import usable_records
from .investigation_search import (
    DisplayCriteria, SearchCriteria, SearchPrivacy, SearchResults, display_criteria, own_history, search_case_records,
)
from .models import AuditEvent, EvidenceAccessEvent, EvidenceRecord, EvidenceUpload, EvidenceVerification, InvestigationQuery, InvestigationReport


router = APIRouter(prefix="/api/cases/{case_id}/reports", tags=["Investigation reports"], dependencies=[Depends(no_store)])


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    search_id: UUID
    conclusions: str = Field(default="", max_length=4000)


class ReportCase(BaseModel):
    id: UUID
    reference: str
    title: str
    status: str
    created_at: datetime
    updated_at: datetime


class ReportIntegrity(BaseModel):
    upload_id: UUID
    sha256: str
    status: str
    reason: str | None
    checked_at: datetime | None
    originals_allowed: bool


class ReportEvent(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    action: str
    outcome: str
    reason: str
    evidence_id: UUID | None
    created_at: datetime


class SavedReport(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    created_at: datetime


class ReportView(SavedReport):
    case: ReportCase
    author: str
    search_id: UUID
    search_saved_at: datetime
    criteria: DisplayCriteria
    findings: SearchResults
    conclusions: str
    integrity: list[ReportIntegrity]
    access_decisions: list[ReportEvent]
    audit: list[ReportEvent]


def owned_reports(principal: Principal, case_id: UUID, version: int):
    return select(InvestigationReport).where(
        InvestigationReport.investigation_id == case_id, InvestigationReport.actor_id == principal.user.id,
        InvestigationReport.access_version == version,
    )


def get_report(session: Session, principal: Principal, case_id: UUID, report_id: UUID) -> ReportView:
    _, version = case_access(session, case_id, principal.user.id)
    row = session.scalar(owned_reports(principal, case_id, version).where(InvestigationReport.id == report_id))
    if row is None:
        raise HTTPException(404, "Report not found.")
    return ReportView.model_validate(row.snapshot)


def integrity_snapshot(session: Session, case_id: UUID, upload_ids: set[UUID]) -> list[ReportIntegrity]:
    if not upload_ids:
        return []
    latest = (
        select(EvidenceVerification.upload_id, EvidenceVerification.status, EvidenceVerification.reason, EvidenceVerification.checked_at,
               func.row_number().over(
                   partition_by=EvidenceVerification.upload_id,
                   order_by=(EvidenceVerification.checked_at.desc(), EvidenceVerification.id.desc()),
               ).label("rank"))
        .where(EvidenceVerification.upload_id.in_(upload_ids)).subquery()
    )
    return [
        ReportIntegrity(upload_id=upload.id, sha256=upload.sha256, status=status or "unchecked",
                        reason=reason, checked_at=checked_at, originals_allowed=upload.original_access_enabled)
        for upload, status, reason, checked_at in session.execute(
            select(EvidenceUpload, latest.c.status, latest.c.reason, latest.c.checked_at)
            .outerjoin(latest, (latest.c.upload_id == EvidenceUpload.id) & (latest.c.rank == 1))
            .where(EvidenceUpload.investigation_id == case_id, EvidenceUpload.id.in_(upload_ids))
            .order_by(EvidenceUpload.created_at, EvidenceUpload.id),
        )
    ]


@router.post("", status_code=201, response_model=ReportView)
def generate_report(
    case_id: UUID, options: ReportRequest, principal: Authenticated, session: DatabaseSession,
) -> ReportView:
    case, version = case_access(session, case_id, principal.user.id)
    search = session.scalar(own_history(case_id, principal.user.id, version).where(
        InvestigationQuery.id == options.search_id,
    ))
    if search is None:
        raise HTTPException(404, "Saved search not found.")
    criteria = SearchCriteria.model_validate(search.criteria).model_copy(update={"privacy": SearchPrivacy()})
    findings = search_case_records(session, case_id, criteria, principal.user.id if version else None)
    uploads = {match.record.upload_id for match in [*findings.direct, *findings.connected]}
    integrity = integrity_snapshot(session, case_id, uploads)
    access_events = select(EvidenceAccessEvent).where(
        EvidenceAccessEvent.case_id == case_id, EvidenceAccessEvent.upload_id.in_(uploads),
    )
    if version:
        access_events = access_events.where(EvidenceAccessEvent.actor_id == principal.user.id)
    access_decisions = session.scalars(access_events.order_by(
        EvidenceAccessEvent.created_at.desc(), EvidenceAccessEvent.id.desc(),
    ).limit(12)).all() if uploads else []
    audit = session.scalars(select(AuditEvent).where(
        AuditEvent.scope == str(case_id), or_(AuditEvent.evidence_id.is_(None), AuditEvent.evidence_id.in_(uploads)),
    ).order_by(AuditEvent.sequence.desc()).limit(15)).all() if not version else []
    view = ReportView(
        id=uuid4(), created_at=datetime.now(UTC),
        case=ReportCase(id=case.id, reference=case.reference, title=case.title, status=case.status,
                        created_at=case.created_at, updated_at=case.updated_at),
        author=principal.user.display_name, search_id=search.id, search_saved_at=search.created_at,
        criteria=display_criteria(criteria), findings=findings, conclusions=options.conclusions,
        integrity=integrity,
        access_decisions=[ReportEvent(action=row.action, outcome=row.outcome, reason=row.reason,
                                     evidence_id=row.upload_id, created_at=row.created_at) for row in access_decisions],
        audit=[ReportEvent.model_validate(row) for row in audit],
    )
    session.add(InvestigationReport(
        id=view.id, investigation_id=case_id, actor_id=principal.user.id,
        created_at=view.created_at, snapshot=view.model_dump(mode="json"), access_version=version,
    ))
    audit_event(session, "report.generate", "allowed", "protected_snapshot", actor_id=principal.user.id, case_id=case_id)
    session.commit()
    return view


@router.get("", response_model=list[SavedReport])
def list_reports(
    case_id: UUID, principal: Authenticated, session: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=30)] = 15,
):
    _, version = case_access(session, case_id, principal.user.id)
    return session.scalars(owned_reports(principal, case_id, version).order_by(
        InvestigationReport.created_at.desc(), InvestigationReport.id.desc(),
    ).limit(limit)).all()


@router.get("/{report_id}", response_model=ReportView)
def saved_report(case_id: UUID, report_id: UUID, principal: Authenticated, session: DatabaseSession) -> ReportView:
    report = get_report(session, principal, case_id, report_id)
    require_current_evidence(session, principal, case_id, report, "report.view")
    return report


def require_current_evidence(
    session: Session, principal: Principal, case_id: UUID, report: ReportView, action: str,
) -> None:
    records = {row.record.id for row in [*report.findings.direct, *report.findings.connected]}
    if records:
        eligible = set(session.scalars(usable_records(case_id, EvidenceRecord.id).where(
            EvidenceRecord.id.in_(records), visible_uploads(principal.user.id),
        )))
        if eligible != records:
            audit_event(session, action, "denied", "evidence_changed", actor_id=principal.user.id, case_id=case_id)
            session.commit()
            raise HTTPException(409, "Evidence eligibility changed. Generate a fresh report.")


@router.post("/{report_id}/export/{format}", response_class=Response, responses={200: {"content": {
    "application/pdf": {"schema": {"type": "string", "format": "binary"}},
    "application/json": {"schema": {"type": "object"}},
}}})
def export_report(
    case_id: UUID, report_id: UUID, format: Literal["json", "pdf"], principal: Authenticated, session: DatabaseSession,
) -> Response:
    report = get_report(session, principal, case_id, report_id)
    require_current_evidence(session, principal, case_id, report, "report.export")
    if format == "pdf":
        from .report_pdf import render_pdf

        content = render_pdf(report)
        media_type = "application/pdf"
    else:
        content = report.model_dump_json(indent=2)
        media_type = "application/json"
    audit_event(session, "report.export", "allowed", format, actor_id=principal.user.id, case_id=case_id)
    session.commit()
    return Response(content, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="{report.case.reference}-investigation-report.{format}"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })
