from hashlib import sha256
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.models import EvidenceAccessEvent, EvidencePayload, InvestigationMember
from test_auth import administrator_login, auth_environment, client
from test_cases import investigator, new_case
from test_evidence import PROCESS_CSV
from test_integrity import stored_upload


def change_access(client, url, headers, enabled):
    return client.put(url + "/original-access", headers=headers, json={"enabled": enabled})


def add_member(client, url, headers):
    user_id = client.get("/api/auth/me", headers=headers).json()["id"]
    case_id = url.split("/")[3]
    with Session(engine_for(database_url())) as session:
        session.add(InvestigationMember(investigation_id=UUID(case_id), user_id=UUID(user_id)))
        session.commit()


def test_restriction_release_revocation_and_audit(client, stored_upload):
    owner, url, upload_id, _ = stored_upload
    access = client.get(url + "/original-access", headers=owner)
    assert access.json() == {"enabled": False, "can_manage": True, "can_request": True, "recent_events": []}
    blocked = client.post(url + "/original", headers=owner)
    assert blocked.status_code == 403
    assert "attachment" not in blocked.headers.get("content-disposition", "")
    assert client.get(url + "/integrity", headers=owner).json() == []
    assert change_access(client, url, owner, True).json()["enabled"]
    released = client.post(url + "/original", headers=owner)
    assert released.status_code == 200
    assert released.content == PROCESS_CSV
    assert sha256(released.content).digest() == sha256(PROCESS_CSV).digest()
    assert released.headers["cache-control"] == "no-store"
    assert released.headers["content-type"] == "application/octet-stream"
    assert released.headers["content-disposition"] == "attachment; filename*=UTF-8''synthetic-process.csv"
    assert released.headers["x-content-type-options"] == "nosniff"
    assert client.get(url + "/original", headers=owner).status_code == 405
    assert client.get(url + "/integrity", headers=owner).json()[0]["status"] == "verified"
    assert not change_access(client, url, owner, False).json()["enabled"]
    assert client.post(url + "/original", headers=owner).status_code == 403
    recent = client.get(url + "/original-access", headers=owner).json()["recent_events"]
    assert sorted(row["reason"] for row in recent) == ["disabled", "enabled", "match", "permission_disabled", "permission_disabled"]
    with Session(engine_for(database_url())) as session:
        assert len(session.scalars(select(EvidenceAccessEvent).where(EvidenceAccessEvent.upload_id == upload_id)).all()) == 5


def test_role_case_membership_and_owner_checks(client, stored_upload):
    owner, url, upload_id, _ = stored_upload
    colleague = investigator(client)
    admin = administrator_login(client)
    assert change_access(client, url, owner, True).status_code == 200
    assert client.post(url + "/original").status_code == 401
    assert client.post(url + "/original", headers=colleague).status_code == 404
    other = new_case(client, owner)
    other_url = f"/api/cases/{other['id']}/evidence/{upload_id}"
    assert client.post(other_url + "/original", headers=owner).status_code == 404
    add_member(client, url, admin)
    assert client.post(url + "/original", headers=admin).status_code == 403
    add_member(client, url, colleague)
    assert change_access(client, url, colleague, False).status_code == 403
    assert client.post(url + "/original", headers=colleague).content == PROCESS_CSV
    events = client.get(url + "/original-access", headers=colleague).json()["recent_events"]
    assert {row["reason"] for row in events} == {"target_not_accessible", "owner_required", "match"}
    with Session(engine_for(database_url())) as session:
        anonymous = session.scalar(select(EvidenceAccessEvent).where(
            EvidenceAccessEvent.upload_id == upload_id, EvidenceAccessEvent.reason == "authentication_required",
        ))
        assert anonymous.actor_id is None and anonymous.outcome == "denied"


def test_integrity_failure_blocks_release_even_after_prior_verification(client, stored_upload):
    owner, url, upload_id, _ = stored_upload
    assert change_access(client, url, owner, True).status_code == 200
    assert client.post(url + "/integrity", headers=owner).json()["status"] == "verified"
    with Session(engine_for(database_url())) as session:
        payload = session.get_one(EvidencePayload, upload_id)
        payload.ciphertext = bytes([payload.ciphertext[0] ^ 1]) + payload.ciphertext[1:]
        session.commit()
    blocked = client.post(url + "/original", headers=owner)
    assert blocked.status_code == 409
    assert PROCESS_CSV not in blocked.content and "content-disposition" not in blocked.headers
    assert client.get(url + "/records", headers=owner).status_code == 409
    assert client.get(url + "/integrity", headers=owner).json()[0]["reason"] == "authentication_failed"
    assert client.get(url + "/original-access", headers=owner).json()["recent_events"][0]["outcome"] == "failed"
