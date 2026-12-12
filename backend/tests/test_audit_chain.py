from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.audit_chain import audit_event, verify_chain
from app.database import database_url, engine_for
from app.models import AuditEvent
from test_auth import administrator_login, auth_environment, client, new_registration, register_investigator
from test_cases import investigator
from test_integrity import stored_upload


def test_case_activity_is_chained_and_case_scoped(client, stored_upload):
    owner, upload, upload_id, _ = stored_upload
    base = upload.split("/evidence/")[0]
    assert client.post(upload + "/integrity", headers=owner).status_code == 201
    assert client.post(upload + "/original", headers=owner).status_code == 403
    first = client.get(base + "/audit", headers=owner, params={"limit": 2})
    assert first.status_code == 200 and first.headers["cache-control"] == "no-store"
    entries = first.json()
    assert [row["action"] for row in entries] == ["original.download", "evidence.integrity"]
    assert entries[0]["evidence_id"] == str(upload_id) and entries[0]["outcome"] == "denied"
    assert entries[0]["previous_hash"] == entries[1]["entry_hash"]
    earlier = client.get(base + "/audit", headers=owner, params={"before": entries[1]["sequence"]}).json()
    assert [row["action"] for row in earlier] == ["evidence.upload", "case.create"]
    check = client.get(base + "/audit/verify", headers=owner)
    assert check.json() == {"intact": True, "checked": 4, "first_problem": None}
    other = investigator(client)
    assert client.get(base + "/audit", headers=other).status_code == 404
    assert client.get(base + "/audit/verify", headers=other).status_code == 404
    assert client.get("/api/admin/audit", headers=owner).status_code == 403


def test_system_log_captures_failed_login_without_recording_submitted_credentials(client):
    registration = new_registration()
    register_investigator(client, registration)
    attempt = "test-incorrect-password"
    assert client.post("/api/auth/login", json={"email": registration["email"], "password": attempt}).status_code == 401
    admin = administrator_login(client)
    entries = client.get("/api/admin/audit", headers=admin)
    assert entries.status_code == 200
    assert registration["email"] not in entries.text and attempt not in entries.text
    assert any(item["action"] == "auth.login" and item["outcome"] == "denied" for item in entries.json())
    assert client.get("/api/admin/audit/verify", headers=admin).json()["intact"] is True


def test_concurrent_events_chain_and_verifier_detects_invalid_entry(auth_environment):
    case_id = uuid4()
    scope = str(case_id)
    engine = engine_for(database_url())

    def append(index):
        with Session(engine) as session:
            audit_event(session, "test.event", "allowed", str(index), case_id=case_id)
            session.commit()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(append, range(8)))
    with Session(engine) as session:
        assert verify_chain(session, scope) == (True, 8, None)
        with pytest.raises(DBAPIError, match="Audit events are append-only"):
            session.execute(update(AuditEvent).where(AuditEvent.scope == scope).values(reason="fixture change"))
        session.rollback()
        last = session.scalar(select(AuditEvent).where(AuditEvent.scope == scope, AuditEvent.sequence == 8))
        session.add(AuditEvent(
            scope=scope, sequence=9, case_id=UUID(scope), action="test.fixture", outcome="allowed",
            reason="invalid hash fixture", created_at=datetime.now(UTC), previous_hash=last.entry_hash, entry_hash="0" * 64,
        ))
        session.commit()
        assert verify_chain(session, scope) == (False, 8, 9)
