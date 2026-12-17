"""Apply disclosure policy before serializing case previews."""
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .auth import Principal
from .models import RoleName


PUBLIC_FIELDS = {
    "modified_utc", "observed_utc", "size_bytes",
    "timestamp", "process_id", "parent_process_id", "event_id", "event_record_id",
    "process_start", "parent_start", "download_time", "file_time", "process_time",
    "connection_time", "visit_time", "parent_time", "event_time", "child_time", "matching_field",
}


def protected_fields(fields: dict[str, str | int]) -> dict[str, str | int]:
    return {name: value if name in PUBLIC_FIELDS else "Hidden" for name, value in fields.items()}


def protected_title(kind: str, attributes: dict[str, str | int], reference: str) -> str:
    if kind == "process_log" and "process_id" in attributes:
        return f"PID {attributes['process_id']}"
    if kind == "system_log" and "event_id" in attributes:
        return f"Event {attributes['event_id']}"
    return f"Record {reference}"


def authorize_disclosure(
    session: Session, principal: Principal, case_id: UUID, action: str, upload_id: UUID | None = None,
) -> None:
    # The endpoint has already verified membership and upload scope.
    allowed = any(role.name == RoleName.INVESTIGATOR for role in principal.user.roles)
    audit_event(session, action, "allowed" if allowed else "denied",
                "sensitive_fields" if allowed else "investigator_required",
                actor_id=principal.user.id, case_id=case_id, evidence_id=upload_id)
    session.commit()
    if not allowed:
        raise HTTPException(403, "Only a case investigator can reveal protected fields.")
