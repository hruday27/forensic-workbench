from datetime import UTC, datetime
from secrets import token_hex
from uuid import UUID

import pytest
from sqlalchemy.orm import Session

from app import evidence
from app.database import database_url, engine_for
from app.models import EvidencePayload, EvidenceUpload, EvidenceVerification
from test_auth import auth_environment, client
from test_cases import investigator, new_case
from test_evidence import send_file


@pytest.fixture
def stored_upload(client, monkeypatch):
    key = token_hex(32)
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", key)
    headers = investigator(client)
    case = new_case(client, headers)
    collection_url = f"/api/cases/{case['id']}/evidence"
    response = send_file(client, collection_url, headers)
    assert response.status_code == 201, response.text
    upload = response.json()
    upload_url = f"{collection_url}/{upload['id']}"
    return headers, upload_url, UUID(upload["id"]), key


def verify(client, upload_url, headers):
    response = client.post(upload_url + "/integrity", headers=headers)
    assert response.status_code == 201, response.text
    result = response.json()
    assert set(result) == {"id", "status", "reason", "checked_at"}
    return result


def test_intact_original_is_verified_and_checks_are_saved(client, stored_upload, monkeypatch):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 7, 12, tzinfo=UTC)

    monkeypatch.setattr(evidence, "datetime", FixedClock)
    headers, url, upload_id, _ = stored_upload
    assert client.get(url + "/integrity", headers=headers).json() == []
    first = verify(client, url, headers)
    second = verify(client, url, headers)
    assert (first["status"], first["reason"]) == ("verified", "match")
    assert second["id"] != first["id"]
    assert client.get(url + "/integrity", headers=headers).json() == [second, first]
    assert client.get(url + "/integrity?limit=1&offset=1", headers=headers).json() == [first]
    assert client.get(url + "/records", headers=headers).status_code == 200
    owner = UUID(client.get("/api/auth/me", headers=headers).json()["id"])
    with Session(engine_for(database_url())) as session:
        saved = session.get_one(EvidenceVerification, UUID(second["id"]))
        assert saved.upload_id == upload_id and saved.checked_by == owner


def test_changed_ciphertext_blocks_preview_until_an_intact_original_passes(client, monkeypatch, stored_upload):
    headers, url, upload_id, key = stored_upload
    with Session(engine_for(database_url())) as session:
        payload = session.get_one(EvidencePayload, upload_id)
        original_ciphertext = payload.ciphertext
        payload.ciphertext = bytes([original_ciphertext[0] ^ 1]) + original_ciphertext[1:]
        session.commit()

    failed = verify(client, url, headers)
    assert (failed["status"], failed["reason"]) == ("failed", "authentication_failed")
    assert client.get(url + "/records", headers=headers).status_code == 409
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", token_hex(32))
    unavailable = verify(client, url, headers)
    assert (unavailable["status"], unavailable["reason"]) == ("unavailable", "key_unwrap_failed")
    assert client.get(url + "/records", headers=headers).status_code == 409

    with Session(engine_for(database_url())) as session:
        session.get_one(EvidencePayload, upload_id).ciphertext = original_ciphertext
        session.commit()
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", key)
    restored = verify(client, url, headers)
    assert restored["status"] == "verified"
    assert client.get(url + "/records", headers=headers).status_code == 200


def test_intact_ciphertext_with_wrong_intake_fingerprint_is_rejected(client, stored_upload):
    headers, url, upload_id, _ = stored_upload
    with Session(engine_for(database_url())) as session:
        session.get_one(EvidenceUpload, upload_id).sha256 = "0" * 64
        session.commit()

    result = verify(client, url, headers)
    assert (result["status"], result["reason"]) == ("failed", "digest_mismatch")
    assert client.get(url + "/records", headers=headers).status_code == 409


def test_missing_key_and_missing_payload_are_unavailable(client, monkeypatch, stored_upload):
    headers, url, upload_id, _ = stored_upload
    monkeypatch.delenv("FORENSICS_EVIDENCE_KEY")
    result = verify(client, url, headers)
    assert (result["status"], result["reason"]) == ("unavailable", "key_unavailable")

    with Session(engine_for(database_url())) as session:
        session.delete(session.get_one(EvidencePayload, upload_id))
        session.commit()
    result = verify(client, url, headers)
    assert (result["status"], result["reason"]) == ("unavailable", "payload_missing")


def test_only_case_members_can_read_or_run_integrity_checks(client, stored_upload):
    headers, url, upload_id, _ = stored_upload
    other = investigator(client)
    other_case = new_case(client, headers)
    wrong_case_url = f"/api/cases/{other_case['id']}/evidence/{upload_id}/integrity"
    assert client.get(url + "/integrity").status_code == 401
    assert client.get(url + "/integrity", headers=other).status_code == 404
    assert client.post(url + "/integrity", headers=other).status_code == 404
    assert client.get(wrong_case_url, headers=headers).status_code == 404
    assert client.post(wrong_case_url, headers=headers).status_code == 404
    assert client.get(url + "/integrity", headers=headers).json() == []
