from datetime import UTC, datetime
from hmac import compare_digest, digest
import json
import os
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .models import AuditEvent, AuditHead


SYSTEM_SCOPE = "system"
GENESIS = "0" * 64


def audit_key() -> bytes:
    secret = os.environ.get("FORENSICS_AUDIT_SECRET", "").encode()
    if len(secret) < 32:
        raise HTTPException(503, "Audit signing is not configured.")
    return secret


def sign(key: bytes, domain: str, fields: list) -> str:
    message = json.dumps([domain, *fields], ensure_ascii=True, separators=(",", ":"))
    return digest(key, message.encode("ascii"), "sha256").hex()


def hash_entry(key: bytes, row: AuditEvent) -> str:
    return sign(key, "audit-event-v1", [
        row.scope, row.sequence, row.previous_hash,
        str(row.actor_id) if row.actor_id else None,
        str(row.case_id) if row.case_id else None,
        str(row.evidence_id) if row.evidence_id else None,
        row.action, row.outcome, row.reason, row.created_at.astimezone(UTC).isoformat(timespec="microseconds"),
    ])


def head_seal(key: bytes, scope: str, sequence: int, entry_hash: str) -> str:
    return sign(key, "audit-head-v1", [scope, sequence, entry_hash])


def equal_hash(actual: str, expected: str) -> bool:
    return compare_digest(actual.encode("utf-8"), expected.encode("utf-8"))


def audit_event(
    session: Session, action: str, outcome: str, reason: str, *,
    actor_id: UUID | None = None, case_id: UUID | None = None, evidence_id: UUID | None = None,
    system: bool = False,
) -> None:
    key = audit_key()
    scope = str(case_id) if case_id and not system else SYSTEM_SCOPE
    session.execute(insert(AuditHead).values(
        scope=scope, last_sequence=0, last_hash=GENESIS, seal=head_seal(key, scope, 0, GENESIS),
    ).on_conflict_do_nothing(index_elements=[AuditHead.scope]))
    head = session.get_one(AuditHead, scope, with_for_update=True, populate_existing=True)
    if not equal_hash(head.seal, head_seal(key, scope, head.last_sequence, head.last_hash)):
        raise HTTPException(503, "Audit chain checkpoint verification failed.")
    if head.last_sequence:
        tail = session.get(AuditEvent, (scope, head.last_sequence))
        if tail is None or not equal_hash(head.last_hash, tail.entry_hash) or not equal_hash(tail.entry_hash, hash_entry(key, tail)):
            raise HTTPException(503, "The latest audit entry failed verification.")
    row = AuditEvent(
        scope=scope, sequence=head.last_sequence + 1, previous_hash=head.last_hash,
        actor_id=actor_id, case_id=case_id, evidence_id=evidence_id,
        action=action, outcome=outcome, reason=reason, created_at=datetime.now(UTC),
    )
    row.entry_hash = hash_entry(key, row)
    head.last_sequence, head.last_hash = row.sequence, row.entry_hash
    head.seal = head_seal(key, scope, row.sequence, row.entry_hash)
    session.add(row)


def verify_chain(session: Session, scope: str) -> tuple[bool, int, int | None]:
    key = audit_key()
    head = session.get(AuditHead, scope, with_for_update={"read": True})
    if head is None:
        found = session.scalar(select(AuditEvent.sequence).where(AuditEvent.scope == scope).limit(1))
        if found is None:
            return True, 0, None
        head = session.get(AuditHead, scope, with_for_update={"read": True})
        if head is None:
            return False, 0, 1

    sequence, previous = 0, GENESIS
    entries = session.scalars(
        select(AuditEvent).where(AuditEvent.scope == scope).order_by(AuditEvent.sequence).execution_options(yield_per=500),
    )
    try:
        for row in entries:
            if (row.sequence != sequence + 1 or not equal_hash(row.previous_hash, previous)
                    or not equal_hash(row.entry_hash, hash_entry(key, row))):
                return False, sequence, sequence + 1
            sequence, previous = row.sequence, row.entry_hash
    finally:
        entries.close()
    valid = (sequence == head.last_sequence and equal_hash(previous, head.last_hash)
             and equal_hash(head.seal, head_seal(key, scope, sequence, previous)))
    return valid, sequence, None if valid else sequence + 1
