from pathlib import Path
from uuid import UUID

from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.evidence_keys import ACTIVE_KEY_FILE, active_wrapping_key, main, rotate_wrapping_key
from app.models import EvidencePayload
from test_auth import auth_environment, client
from test_cases import investigator, new_case
from test_evidence import send_file
from test_integrity import stored_upload, verify


def use_keys(monkeypatch, directory: Path) -> str:
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEYS_DIR", str(directory))
    return rotate_wrapping_key(directory)


def upload_to_new_case(client, headers):
    case = new_case(client, headers)
    url = f"/api/cases/{case['id']}/evidence"
    response = send_file(client, url, headers)
    assert response.status_code == 201, response.text
    record = response.json()
    return f"{url}/{record['id']}", UUID(record["id"])


def protection(client, url, headers):
    response = client.get(url + "/protection", headers=headers)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()


def test_initialize_bootstraps_a_fresh_key_directory_and_preserves_the_active_key(monkeypatch, tmp_path):
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEYS_DIR", str(tmp_path))
    assert main(["initialize"]) == 0
    first = active_wrapping_key()
    assert main(["initialize"]) == 0
    assert active_wrapping_key() == first
    (tmp_path / ACTIVE_KEY_FILE).unlink()
    assert main(["initialize"]) == 1
    assert list(tmp_path.glob("key-*.key")) == [tmp_path / f"{first.id}.key"]


def test_rotation_preserves_legacy_and_versioned_originals(client, monkeypatch, stored_upload, tmp_path):
    headers, legacy_url, legacy_id, _ = stored_upload
    with Session(engine_for(database_url())) as session:
        original = session.get_one(EvidencePayload, legacy_id)
        legacy_seal = (original.nonce, original.wrapped_key, original.ciphertext)
        assert original.wrapping_key_id == "legacy"

    first_key = use_keys(monkeypatch, tmp_path)
    first_url, first_id = upload_to_new_case(client, headers)
    second_key = rotate_wrapping_key(tmp_path)
    second_url, _ = upload_to_new_case(client, headers)

    assert first_key != second_key
    for url, expected in ((legacy_url, "legacy"), (first_url, first_key), (second_url, second_key)):
        assert protection(client, url, headers) == {
            "cipher": "AES-256-GCM", "key_wrap": "AES-256-KW",
            "stored_key_id": expected, "active_key_id": second_key, "stored_key_available": True,
        }
        assert verify(client, url, headers)["status"] == "verified"

    with Session(engine_for(database_url())) as session:
        legacy = session.get_one(EvidencePayload, legacy_id)
        assert (legacy.nonce, legacy.wrapped_key, legacy.ciphertext) == legacy_seal
        assert session.get_one(EvidencePayload, first_id).wrapping_key_id == first_key


def test_protection_status_hides_key_material_and_is_case_scoped(client, monkeypatch, stored_upload, tmp_path, capsys):
    headers, url, _, _ = stored_upload
    key_id = use_keys(monkeypatch, tmp_path)
    assert main(["status"]) == 0
    assert capsys.readouterr().out.strip() == f"Active evidence wrapping key ID: {key_id}"
    response = client.get(url + "/protection", headers=headers)
    assert active_wrapping_key().material.hex() not in response.text
    assert client.get(url + "/protection").status_code == 401
    other = investigator(client)
    assert client.get(url + "/protection", headers=other).status_code == 404
    assert client.get(url + "/protection", headers=headers).json()["active_key_id"] == key_id


def test_recorded_key_unavailable_does_not_try_the_current_key(client, monkeypatch, stored_upload, tmp_path):
    headers, _, _, _ = stored_upload
    key_id = use_keys(monkeypatch, tmp_path)
    url, _ = upload_to_new_case(client, headers)
    active = rotate_wrapping_key(tmp_path)
    key_file = tmp_path / f"{key_id}.key"
    saved = key_file.rename(tmp_path / "held.key")
    assert protection(client, url, headers)["stored_key_available"] is False
    assert protection(client, url, headers)["active_key_id"] == active
    assert verify(client, url, headers)["reason"] == "key_unavailable"
    saved.rename(key_file)
    assert verify(client, url, headers)["status"] == "verified"


def test_bad_active_key_blocks_new_upload_and_leaves_legacy_readable(client, monkeypatch, stored_upload, tmp_path):
    headers, url, _, _ = stored_upload
    use_keys(monkeypatch, tmp_path)
    (tmp_path / ACTIVE_KEY_FILE).write_text("../legacy", encoding="ascii")
    case = new_case(client, headers)
    endpoint = f"/api/cases/{case['id']}/evidence"
    assert send_file(client, endpoint, headers).status_code == 503
    assert client.get(endpoint, headers=headers).json()["items"] == []
    assert protection(client, url, headers)["active_key_id"] is None
    assert verify(client, url, headers)["status"] == "verified"


def test_unchanged_ciphertext_cannot_be_reused_under_another_upload(client, monkeypatch, stored_upload, tmp_path):
    headers, _, _, _ = stored_upload
    use_keys(monkeypatch, tmp_path)
    _, original_id = upload_to_new_case(client, headers)
    other_url, other_id = upload_to_new_case(client, headers)
    with Session(engine_for(database_url())) as session:
        original = session.get_one(EvidencePayload, original_id)
        other = session.get_one(EvidencePayload, other_id)
        other.nonce, other.wrapped_key, other.ciphertext = original.nonce, original.wrapped_key, original.ciphertext
        session.commit()

    outcome = verify(client, other_url, headers)
    assert (outcome["status"], outcome["reason"]) == ("failed", "authentication_failed")
    assert client.get(other_url + "/records", headers=headers).status_code == 409
