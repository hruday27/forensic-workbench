from collections.abc import Iterable
from hashlib import sha256
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from neo4j.exceptions import DriverError, Neo4jError
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Authenticated
from .cases import no_store, require_case
from .database import DatabaseSession, database_url
from .graph_rules import RULE_VERSION, Artifact, related
from .graph_store import GraphConfigurationError, build_graph, graph_preview
from .models import EvidenceRecord, EvidenceUpload, EvidenceVerification, Investigation


router = APIRouter(prefix="/api/cases/{case_id}/graph", tags=["Evidence graph"], dependencies=[Depends(no_store)])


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


class GraphLink(BaseModel):
    id: str
    source: UUID
    target: UUID
    kind: Literal["saved_as", "executed_as", "opened_connection"]
    confidence: Literal["source_linked", "inferred"]
    rule: str
    explanation: str
    support: dict[str, str | int]


class GraphView(BaseModel):
    state: Literal["empty", "pending", "stale", "ready"]
    revision: str | None = None
    node_count: int = 0
    edge_count: int = 0
    nodes: list[GraphNode] = Field(default_factory=list)
    links: list[GraphLink] = Field(default_factory=list)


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


def usable_records(case_id: UUID, *columns):
    return (
        eligible_records(*columns).where(EvidenceUpload.investigation_id == case_id).order_by(EvidenceRecord.id)
    )


def signature(ids: Iterable[UUID]) -> tuple[str, int]:
    digest = sha256(f"graph-rules-v{RULE_VERSION}".encode("ascii"))
    count = 0
    for record_id in ids:
        digest.update(record_id.bytes)
        count += 1
    return digest.hexdigest(), count


def case_graph_key(case_id: UUID) -> str:
    return f"{database_url().database}/{case_id}"


def read_graph(session: Session, case_id: UUID) -> GraphView:
    revision, count = signature(session.scalars(usable_records(case_id, EvidenceRecord.id)))
    if not count:
        return GraphView(state="empty")
    data = graph_preview(case_graph_key(case_id), revision)
    current_revision, current_count = signature(session.scalars(usable_records(case_id, EvidenceRecord.id)))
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
def case_graph(case_id: UUID, principal: Authenticated, session: DatabaseSession) -> GraphView:
    require_case(session, case_id, principal.user.id)
    try:
        return read_graph(session, case_id)
    except (DriverError, Neo4jError, GraphConfigurationError):
        raise HTTPException(503, "The Neo4j graph store is unavailable.") from None


@router.post("", response_model=GraphView)
def rebuild_case_graph(case_id: UUID, principal: Authenticated, session: DatabaseSession) -> GraphView:
    require_case(session, case_id, principal.user.id)
    # This lock orders graph builds for the same case across API workers.
    session.scalar(select(Investigation.id).where(Investigation.id == case_id).with_for_update(key_share=True))
    records = session.execute(usable_records(case_id, EvidenceRecord, EvidenceUpload.artifact_type)).all()
    revision, count = signature(record.id for record, _ in records)
    if not count:
        return GraphView(state="empty")
    artifacts = [
        Artifact(str(record.id), str(record.upload_id), kind, record.source_reference, record.attributes)
        for record, kind in records
    ]
    try:
        build_graph(case_graph_key(case_id), revision, artifacts, related(artifacts))
        result = read_graph(session, case_id)
        audit_event(session, "graph.build", "allowed", result.state, actor_id=principal.user.id, case_id=case_id)
        session.commit()
        return result
    except (DriverError, Neo4jError, GraphConfigurationError):
        raise HTTPException(503, "The Neo4j graph store is unavailable.") from None
