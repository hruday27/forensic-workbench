from collections.abc import Iterable
from hashlib import sha256
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from neo4j.exceptions import DriverError, Neo4jError
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Authenticated
from .cases import case_access, no_store, visible_uploads
from .database import DatabaseSession, database_url
from .graph_rules import RelationshipKind, RULE_VERSION, Artifact, related
from .graph_store import GraphConfigurationError, build_graph, graph_preview, graph_timeline
from .evidence_parsing import ArtifactType
from .preview_privacy import authorize_disclosure, protected_fields, protected_title
from .models import EvidenceRecord, EvidenceUpload, EvidenceVerification, Investigation


router = APIRouter(prefix="/api/cases/{case_id}/graph", tags=["Evidence graph"], dependencies=[Depends(no_store)])


class ReviewSource(BaseModel):
    id: UUID
    upload_id: UUID
    source_reference: str
    timestamp: str


class GraphNode(BaseModel):
    id: UUID
    upload_id: UUID
    kind: str
    title: str
    upload_filename: str | None = None
    upload_sha256: str | None = None
    original_access_enabled: bool = False
    source_reference: str
    attributes: dict[str, str | int]
    review: list[str] = Field(default_factory=list)
    review_sources: list[ReviewSource] = Field(default_factory=list)

    def mask(self):
        self.title = protected_title(self.kind, self.attributes, self.source_reference)
        self.upload_filename = None
        self.attributes = protected_fields(self.attributes)


class GraphLink(BaseModel):
    id: str
    source: UUID
    target: UUID
    kind: RelationshipKind
    confidence: Literal["source_linked", "inferred"]
    rule: str
    explanation: str
    support: dict[str, str | int]


class GraphView(BaseModel):
    state: Literal["empty", "pending", "stale", "ready"]
    revision: str | None = None
    node_count: int = 0
    edge_count: int = 0
    flagged_count: int = 0
    nodes: list[GraphNode] = Field(default_factory=list)
    links: list[GraphLink] = Field(default_factory=list)

    def mask(self):
        for node in self.nodes:
            node.mask()
        for link in self.links:
            link.support = protected_fields(link.support)


class TimelinePage(BaseModel):
    total: int
    items: list[GraphNode]


def latest_verification_status(*, conclusive: bool = False):
    query = select(EvidenceVerification.status).where(EvidenceVerification.upload_id == EvidenceUpload.id)
    if conclusive:
        query = query.where(EvidenceVerification.status.in_(("verified", "failed")))
    return (
        query.order_by(EvidenceVerification.checked_at.desc(), EvidenceVerification.id.desc())
        .limit(1).correlate(EvidenceUpload).scalar_subquery()
    )


def eligible_records(*columns):
    return (
        select(*columns).select_from(EvidenceRecord).join(EvidenceUpload, EvidenceUpload.id == EvidenceRecord.upload_id)
        .where(func.coalesce(latest_verification_status(conclusive=True), "") != "failed")
    )


def usable_records(case_id: UUID, *columns, assignee: UUID | None = None):
    query = eligible_records(*columns).where(EvidenceUpload.investigation_id == case_id).order_by(EvidenceRecord.id)
    return query.where(visible_uploads(assignee)) if assignee is not None else query


def signature(ids: Iterable[UUID]) -> tuple[str, int]:
    digest = sha256(f"graph-rules-v{RULE_VERSION}".encode("ascii"))
    count = 0
    for record_id in ids:
        digest.update(record_id.bytes)
        count += 1
    return digest.hexdigest(), count


def case_graph_key(case_id: UUID, assignee: UUID | None = None) -> str:
    key = f"{database_url().database}/{case_id}"
    return f"{key}/assigned/{assignee}" if assignee is not None else key


def read_graph(session: Session, case_id: UUID, center: UUID | None = None, *, assignee: UUID | None = None) -> GraphView:
    ids = usable_records(case_id, EvidenceRecord.id, assignee=assignee)
    revision, count = signature(session.scalars(ids))
    if not count:
        return GraphView(state="empty")
    data = graph_preview(case_graph_key(case_id, assignee), revision, str(center) if center else None)
    current_revision, current_count = signature(session.scalars(ids))
    if revision != current_revision:
        return GraphView(state="stale" if current_count else "empty", node_count=current_count)
    if data["state"] != "ready":
        return GraphView(state=data["state"], node_count=count)
    # Resolve protection metadata from the current case rather than copying it into Neo4j.
    upload_ids = {UUID(node["upload_id"]) for node in data["nodes"]}
    upload_rows = session.execute(
        select(EvidenceUpload.id, EvidenceUpload.filename, EvidenceUpload.sha256, EvidenceUpload.original_access_enabled)
        .where(EvidenceUpload.investigation_id == case_id, EvidenceUpload.id.in_(upload_ids))
    )
    uploads = {upload_id: (filename, digest, enabled) for upload_id, filename, digest, enabled in upload_rows}
    for node in data["nodes"]:
        if details := uploads.get(UUID(node["upload_id"])):
            node["upload_filename"], node["upload_sha256"], node["original_access_enabled"] = details
    return GraphView.model_validate(data)


@router.get("", response_model=GraphView)
def case_graph(case_id: UUID, principal: Authenticated, session: DatabaseSession,
               reveal: bool = False, center: UUID | None = None) -> GraphView:
    _, version = case_access(session, case_id, principal.user.id)
    assignee = principal.user.id if version else None
    try:
        result = read_graph(session, case_id, center, assignee=assignee)
        if reveal and result.state == "ready":
            authorize_disclosure(session, principal, case_id, "graph.reveal")
        else:
            result.mask()
        return result
    except (DriverError, Neo4jError, GraphConfigurationError):
        raise HTTPException(503, "The Neo4j graph store is unavailable.") from None


@router.get("/timeline")
def timeline(
    case_id: UUID, principal: Authenticated, session: DatabaseSession, revision: str,
    kind: ArtifactType | None = None, flagged: bool = False, reveal: bool = False,
    offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
) -> TimelinePage:
    _, version = case_access(session, case_id, principal.user.id)
    assignee = principal.user.id if version else None
    try:
        page = graph_timeline(case_graph_key(case_id, assignee), revision, kind, flagged, offset, limit)
    except (DriverError, Neo4jError, GraphConfigurationError):
        raise HTTPException(503, "The Neo4j graph store is unavailable.") from None
    current, _ = signature(session.scalars(usable_records(case_id, EvidenceRecord.id, assignee=assignee)))
    if page is None or current != revision:
        raise HTTPException(409, "The evidence changed. Rebuild the graph to refresh the timeline.")
    result = TimelinePage.model_validate(page)
    if reveal:
        authorize_disclosure(session, principal, case_id, "timeline.reveal")
    else:
        for node in result.items:
            node.mask()
    return result


@router.post("", response_model=GraphView)
def rebuild_case_graph(case_id: UUID, principal: Authenticated, session: DatabaseSession) -> GraphView:
    _, version = case_access(session, case_id, principal.user.id)
    assignee = principal.user.id if version else None
    # This lock orders graph builds for the same case across API workers.
    session.scalar(select(Investigation.id).where(Investigation.id == case_id).with_for_update(key_share=True))
    records = session.execute(usable_records(case_id, EvidenceRecord, EvidenceUpload.artifact_type, assignee=assignee)).all()
    revision, count = signature(record.id for record, _ in records)
    if not count:
        return GraphView(state="empty")
    artifacts = [
        Artifact(str(record.id), str(record.upload_id), kind, record.source_reference, record.attributes)
        for record, kind in records
    ]
    try:
        build_graph(case_graph_key(case_id, assignee), revision, artifacts, related(artifacts))
        result = read_graph(session, case_id, assignee=assignee)
        result.mask()
        audit_event(session, "graph.build", "allowed", result.state, actor_id=principal.user.id, case_id=case_id)
        session.commit()
        return result
    except (DriverError, Neo4jError, GraphConfigurationError):
        raise HTTPException(503, "The Neo4j graph store is unavailable.") from None
