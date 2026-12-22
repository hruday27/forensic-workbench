from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from neo4j.exceptions import DriverError, Neo4jError
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import DateTime, case as sql_case, cast, func, or_, select
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Authenticated, Principal
from .cases import case_access, no_store
from .database import DatabaseSession
from .evidence_parsing import ArtifactType, MAX_FIELD_LENGTH, normalize_value
from .graph import case_graph_key, signature, usable_records
from .graph_rules import RelationshipKind, Artifact, node_title
from .graph_store import GraphConfigurationError, graph_paths
from .models import EvidenceRecord, EvidenceUpload, InvestigationQuery, RoleName


router = APIRouter(prefix="/api/cases/{case_id}/search", tags=["Investigation search"], dependencies=[Depends(no_store)])
RESULT_LIMIT = 50
HISTORY_LIMIT = 20
SearchField = Literal[
    "filename", "file_path", "sha256", "process_id", "url", "ip_address", "evidence_id",
    "parent_process_id", "event_id", "port", "host",
]
MatchMode = Literal["exact", "contains"]
GraphState = Literal["not_requested", "pending", "ready", "stale", "unavailable"]
TEXT_FIELDS = {"filename", "file_path", "url"}
PrivacyGroup = Literal["show_filenames", "show_locations", "show_network"]
SENSITIVE_FIELDS: dict[str, PrivacyGroup] = {
    "filename": "show_filenames", "upload_filename": "show_filenames",
    "file_path": "show_locations", "url": "show_locations",
    "ip_address": "show_network", "port": "show_network", "host": "show_network",
}
PREVIEW_FIELDS = ("file_path", "url", "ip_address", "port", "event_id")


class SearchPrivacy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    show_filenames: bool = False
    show_locations: bool = False
    show_network: bool = False


def field_visible(field: str, privacy: SearchPrivacy) -> bool:
    group = SENSITIVE_FIELDS.get(field)
    return group is None or getattr(privacy, group)


class SearchCondition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    field: SearchField
    value: str = Field(min_length=1, max_length=MAX_FIELD_LENGTH)
    mode: MatchMode = "exact"

    @model_validator(mode="after")
    def normalize(self):
        if "\x00" in self.value:
            raise ValueError("A search value cannot contain a null character.")
        if self.field in TEXT_FIELDS:
            return self
        if self.mode != "exact":
            raise ValueError("Contains matching is available for filenames, paths and URLs.")
        try:
            value = UUID(self.value) if self.field == "evidence_id" else normalize_value(self.field, self.value)
        except ValueError:
            raise ValueError(f"Enter a valid {self.field.replace('_', ' ')}.") from None
        self.value = str(value)
        return self


class SearchCriteria(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conditions: list[SearchCondition] = Field(default_factory=list, max_length=6)
    evidence_type: ArtifactType | None = None
    start_time: AwareDatetime | None = None
    end_time: AwareDatetime | None = None
    depth: int = Field(default=0, ge=0, le=3)
    privacy: SearchPrivacy = Field(default_factory=SearchPrivacy)

    @model_validator(mode="after")
    def validate_filters(self):
        if not (self.conditions or self.evidence_type or self.start_time or self.end_time):
            raise ValueError("Enter at least one search condition, evidence type or time boundary.")
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("The start time must be before or equal to the end time.")
        return self


class RecordLabel(BaseModel):
    id: UUID
    kind: ArtifactType
    title: str | None


class SearchRecord(RecordLabel):
    upload_id: UUID
    upload_filename: str | None
    source_reference: str
    timestamp: str | None
    preview: dict[str, str | int | None]


class SearchMatch(BaseModel):
    field: SearchField
    mode: MatchMode
    value: str | int | None
    scope: Literal["record", "upload"] = "record"


class DirectResult(BaseModel):
    record: SearchRecord
    matches: list[SearchMatch]


class SearchStep(BaseModel):
    parent: RecordLabel
    child: RecordLabel
    kind: RelationshipKind
    confidence: Literal["source_linked", "inferred"]
    rule: str
    forward: bool
    explanation: str


class ConnectedResult(BaseModel):
    record: SearchRecord
    path: list[SearchStep]
    needs_review: bool


class SearchResults(BaseModel):
    direct: list[DirectResult]
    connected: list[ConnectedResult] = Field(default_factory=list)
    direct_limited: bool
    connected_limited: bool = False
    graph_state: GraphState = "not_requested"


class DisplayCondition(BaseModel):
    field: SearchField
    mode: MatchMode
    value: str | None


class DisplayCriteria(BaseModel):
    conditions: list[DisplayCondition]
    evidence_type: ArtifactType | None
    start_time: AwareDatetime | None
    end_time: AwareDatetime | None
    depth: int


class DisclosureSummary(BaseModel):
    needs_review: int
    outside_selection: int | None
    revealed: list[PrivacyGroup]


class SearchResponse(SearchResults):
    criteria: DisplayCriteria
    disclosure: DisclosureSummary


class HistoryEntry(BaseModel):
    id: UUID
    criteria: DisplayCriteria
    direct_count: int
    connected_count: int
    created_at: datetime
    disclosure: DisclosureSummary | None


def display_criteria(criteria: SearchCriteria) -> DisplayCriteria:
    return DisplayCriteria(
        conditions=[DisplayCondition(
            field=condition.field, mode=condition.mode,
            value=None if condition.field in SENSITIVE_FIELDS else condition.value,
        ) for condition in criteria.conditions],
        evidence_type=criteria.evidence_type, start_time=criteria.start_time,
        end_time=criteria.end_time, depth=criteria.depth,
    )


def case_records(case_id: UUID, assignee: UUID | None):
    return usable_records(case_id, EvidenceRecord, EvidenceUpload.filename, EvidenceUpload.artifact_type, assignee=assignee)


def record_summary(record: EvidenceRecord, filename: str, kind: str, privacy: SearchPrivacy) -> SearchRecord:
    attributes = record.attributes
    preview = {
        field: attributes[field] if field_visible(field, privacy) else None
        for field in PREVIEW_FIELDS if field in attributes
    }
    title_fields = {
        field: attributes[field]
        for field in ("filename", "ip_address", "port") if field in attributes and field_visible(field, privacy)
    }
    if kind == "process_log" and "process_id" in attributes:
        title_fields["process_id"] = attributes["process_id"]
    artifact = Artifact(str(record.id), str(record.upload_id), kind, record.source_reference, title_fields)
    return SearchRecord(
        id=record.id, upload_id=record.upload_id, upload_filename=filename if privacy.show_filenames else None,
        kind=kind, title=node_title(artifact) if title_fields else None, source_reference=record.source_reference,
        timestamp=attributes.get("timestamp"), preview=preview,
    )


def matched_condition(record: EvidenceRecord, condition: SearchCondition, privacy: SearchPrivacy) -> SearchMatch:
    if condition.field == "evidence_id":
        scope = "record" if str(record.id) == condition.value else "upload"
        return SearchMatch(field=condition.field, mode=condition.mode, value=condition.value, scope=scope)
    if condition.field == "sha256" and record.attributes.get("sha256") != condition.value:
        return SearchMatch(field=condition.field, mode=condition.mode, value=condition.value, scope="upload")
    return SearchMatch(
        field=condition.field, mode=condition.mode,
        value=record.attributes[condition.field] if field_visible(condition.field, privacy) else None,
    )


def direct_search(session: Session, case_id: UUID, criteria: SearchCriteria, assignee: UUID | None) -> SearchResults:
    query = case_records(case_id, assignee).order_by(None)
    event_time = cast(EvidenceRecord.attributes["timestamp"].astext, DateTime(timezone=True))
    partial_exact_scores = []
    for condition in criteria.conditions:
        if condition.field == "evidence_id":
            evidence_id = UUID(condition.value)
            query = query.where(or_(EvidenceRecord.id == evidence_id, EvidenceRecord.upload_id == evidence_id))
            continue
        column = EvidenceRecord.attributes[condition.field].astext
        value = condition.value
        if condition.field in ("filename", "file_path", "host"):
            column = func.lower(column)
            value = value.lower()
        if condition.mode == "contains":
            query = query.where(column.contains(value, autoescape=True))
            partial_exact_scores.append(sql_case((column == value, 1), else_=0))
        elif condition.field == "sha256":
            query = query.where(or_(column == value, EvidenceUpload.sha256 == value))
        else:
            query = query.where(column == value)
    if criteria.evidence_type:
        query = query.where(EvidenceUpload.artifact_type == criteria.evidence_type)
    if criteria.start_time:
        query = query.where(event_time >= criteria.start_time)
    if criteria.end_time:
        query = query.where(event_time <= criteria.end_time)
    if partial_exact_scores:
        query = query.order_by(sum(partial_exact_scores).desc())
    rows = session.execute(query.order_by(event_time.desc().nulls_last(), EvidenceRecord.id).limit(RESULT_LIMIT + 1)).all()
    return SearchResults(
        direct=[
            DirectResult(
                record=record_summary(record, filename, kind, criteria.privacy),
                matches=[matched_condition(record, condition, criteria.privacy) for condition in criteria.conditions],
            )
            for record, filename, kind in rows[:RESULT_LIMIT]
        ],
        direct_limited=len(rows) > RESULT_LIMIT,
    )


def search_case_records(
    session: Session, case_id: UUID, criteria: SearchCriteria, assignee: UUID | None,
) -> SearchResults:
    ids_query = usable_records(case_id, EvidenceRecord.id, assignee=assignee)
    revision = signature(session.scalars(ids_query))[0] if criteria.depth else None
    result = direct_search(session, case_id, criteria, assignee)
    if revision is None or not result.direct:
        return result
    summaries = {str(match.record.id): match.record for match in result.direct}
    try:
        result.graph_state, paths, result.connected_limited = graph_paths(
            case_graph_key(case_id, assignee), revision, list(summaries), criteria.depth, RESULT_LIMIT,
        )
    except (DriverError, Neo4jError, GraphConfigurationError):
        result.graph_state = "unavailable"
        return result

    if paths:
        for record, filename, kind in session.execute(case_records(case_id, assignee).where(
            EvidenceRecord.id.in_([UUID(record_id) for record_id in paths]),
        )):
            summaries[str(record.id)] = record_summary(record, filename, kind, criteria.privacy)
    if signature(session.scalars(ids_query))[0] != revision:
        result = direct_search(session, case_id, criteria, assignee)
        result.graph_state = "stale"
        return result
    if not paths.keys() <= summaries.keys():
        result.graph_state = "stale"
        result.connected_limited = False
        return result
    result.connected = [
        ConnectedResult(
            record=summaries[record_id],
            needs_review=any(step["confidence"] == "inferred" for step in path),
            path=[
                SearchStep(
                    parent=summaries[step["parent"]], child=summaries[step["child"]],
                    kind=step["kind"], rule=step["rule"], confidence=step["confidence"], forward=step["forward"],
                    explanation=step["explanation"],
                )
                for step in path
            ],
        )
        for record_id, path in paths.items()
    ]
    return result


def search_and_log(
    session: Session, case_id: UUID, principal: Principal, criteria: SearchCriteria, version: int,
) -> SearchResponse:
    if any(criteria.privacy.model_dump().values()) and not any(
        role.name == RoleName.INVESTIGATOR for role in principal.user.roles
    ):
        audit_event(session, "search.run", "denied", "investigator_required", actor_id=principal.user.id, case_id=case_id)
        session.commit()
        raise HTTPException(403, "Only case investigators can reveal sensitive search fields.")
    assignee = principal.user.id if version else None
    results = search_case_records(session, case_id, criteria, assignee)
    records = [row.record for row in [*results.direct, *results.connected]]
    outside = None
    complete_graph = not criteria.depth or not results.direct or results.graph_state == "ready"
    if complete_graph and not results.direct_limited and not results.connected_limited:
        unselected = usable_records(case_id, EvidenceRecord.id, assignee=assignee).order_by(None).where(
            EvidenceRecord.id.not_in([record.id for record in records]),
        )
        outside = session.scalar(select(func.count()).select_from(unselected.subquery()))
    revealed = {
        SENSITIVE_FIELDS[field]
        for record in records for field, value in record.preview.items()
        if value is not None and field in SENSITIVE_FIELDS
    }
    for result in results.direct:
        for match in result.matches:
            if match.value is not None and match.field in SENSITIVE_FIELDS:
                revealed.add(SENSITIVE_FIELDS[match.field])
    if any(record.upload_filename is not None for record in records):
        revealed.add("show_filenames")
    disclosure = DisclosureSummary(
        needs_review=sum(row.needs_review for row in results.connected),
        outside_selection=outside, revealed=sorted(revealed),
    )
    session.add(InvestigationQuery(
        investigation_id=case_id, actor_id=principal.user.id, criteria=criteria.model_dump(mode="json"),
        direct_count=len(results.direct), connected_count=len(results.connected),
        access_version=version,
        disclosure={
            **disclosure.model_dump(mode="json"),
            "direct_ids": [str(row.record.id) for row in results.direct],
            "connected_ids": [str(row.record.id) for row in results.connected],
        },
    ))
    audit_event(session, "search.run", "allowed", "fields_revealed" if revealed else "protected_results",
                actor_id=principal.user.id, case_id=case_id)
    session.commit()
    return SearchResponse(
        **results.model_dump(), criteria=display_criteria(criteria), disclosure=disclosure,
    )


def own_history(case_id: UUID, actor_id: UUID, version: int):
    return select(InvestigationQuery).where(
        InvestigationQuery.investigation_id == case_id, InvestigationQuery.actor_id == actor_id,
        InvestigationQuery.access_version == version,
    )


@router.post("", response_model=SearchResponse)
def run_search(case_id: UUID, criteria: SearchCriteria, principal: Authenticated, session: DatabaseSession) -> SearchResponse:
    _, version = case_access(session, case_id, principal.user.id)
    return search_and_log(session, case_id, principal, criteria, version)


@router.get("/history", response_model=list[HistoryEntry])
def search_history(case_id: UUID, principal: Authenticated, session: DatabaseSession):
    _, version = case_access(session, case_id, principal.user.id)
    entries = session.scalars(own_history(case_id, principal.user.id, version).order_by(
        InvestigationQuery.created_at.desc(), InvestigationQuery.id.desc(),
    ).limit(HISTORY_LIMIT))
    return [
        HistoryEntry(
            id=row.id, criteria=display_criteria(SearchCriteria.model_validate(row.criteria)),
            direct_count=row.direct_count, connected_count=row.connected_count, created_at=row.created_at,
            disclosure=DisclosureSummary.model_validate(row.disclosure) if row.disclosure is not None else None,
        )
        for row in entries
    ]


@router.post("/history/{query_id}/rerun", response_model=SearchResponse)
def rerun_search(
    case_id: UUID, query_id: UUID, privacy: SearchPrivacy, principal: Authenticated, session: DatabaseSession,
) -> SearchResponse:
    _, version = case_access(session, case_id, principal.user.id)
    entry = session.scalar(own_history(case_id, principal.user.id, version).where(InvestigationQuery.id == query_id))
    if entry is None:
        raise HTTPException(404, "Saved search not found.")
    criteria = SearchCriteria.model_validate(entry.criteria).model_copy(update={"privacy": privacy})
    return search_and_log(session, case_id, principal, criteria, version)
