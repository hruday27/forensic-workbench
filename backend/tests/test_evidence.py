from hashlib import sha256
from secrets import token_hex
from urllib.parse import quote
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
import pytest
from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.evidence_crypto import evidence_aad
from app.evidence_parsing import ArtifactType, EvidenceFormatError, MAX_UPLOAD_BYTES, parse_evidence
from app.models import EvidencePayload
from test_auth import auth_environment, client
from test_cases import investigator, new_case


PROCESS_CSV = (
    b"timestamp,hostname,image,processid,parentprocessid\r\n"
    b"2026-12-07T10:14:03+05:30,WS-07,C:\\Downloads\\invoice.exe,4820,900\r\n"
    b"2026-12-07T10:14:04,WS-07,,invalid,900\r\n"
)


def send_file(client, url, headers, body=PROCESS_CSV, filename="synthetic-process.csv", artifact="process_log"):
    return client.post(
        url, content=body,
        headers={
            **headers, "Content-Type": "application/octet-stream",
            "X-Evidence-Name": filename, "X-Evidence-Type": artifact,
        },
    )


def test_normalization_preserves_csv_locations_and_reports_invalid_fields():
    first, second = parse_evidence(PROCESS_CSV, "csv", ArtifactType.PROCESS)
    assert first.source_reference == "line 2"
    assert first.attributes == {
        "timestamp": "2026-12-07T04:44:03+00:00", "host": "WS-07",
        "file_path": r"C:\Downloads\invoice.exe", "filename": "invoice.exe",
        "process_id": 4820, "parent_process_id": 900,
    }
    assert second.source_reference == "line 3"
    assert second.attributes == {"host": "WS-07", "parent_process_id": 900}
    assert second.warnings == ["Invalid timestamp.", "Invalid process id."]


def test_json_and_log_records_keep_source_references():
    [network] = parse_evidence(
        b'{"records":[{"destination_ip":"203.0.113.18","destination_port":443}]}', "json", ArtifactType.NETWORK,
    )
    assert network.source_reference == "#/records/0"
    assert network.attributes == {"ip_address": "203.0.113.18", "port": 443}
    [log] = parse_evidence(b'\n{"pid":"0x12d4","host":"WS-07"}\n', "log", ArtifactType.PROCESS)
    assert log.source_reference == "line 2"
    assert log.attributes["process_id"] == 4820
    [note] = parse_evidence("Synthetic system event".encode("utf-16"), "txt", ArtifactType.SYSTEM)
    assert note.attributes == {"message": "Synthetic system event"}


@pytest.mark.parametrize(("content", "suffix"), [
    (b"pid,pid\n1,2", "csv"),
    (b'{"pid":1,"pid":2}', "json"),
    (b'[123]', "json"),
    (b"unstructured process line", "log"),
    (b"\x00not a text export", "txt"),
])
def test_malformed_artifacts_are_rejected(content, suffix):
    with pytest.raises(EvidenceFormatError):
        parse_evidence(content, suffix, ArtifactType.PROCESS)


def test_upload_records_are_scoped_and_original_is_encrypted(client, monkeypatch):
    key = token_hex(32)
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", key)
    owner = investigator(client)
    other = investigator(client)
    case = new_case(client, owner)
    other_case = new_case(client, other)
    url = f"/api/cases/{case['id']}/evidence"
    uploaded = send_file(client, url, owner, filename="synthetic%20process.csv")
    assert uploaded.status_code == 201, uploaded.text
    entry = uploaded.json()
    assert entry["filename"] == "synthetic process.csv"
    assert entry["record_count"] == 2 and entry["warning_count"] == 1
    assert entry["sha256"] == sha256(PROCESS_CSV).hexdigest()
    records_url = f"{url}/{entry['id']}/records"
    page = client.get(records_url, params={"limit": 1, "offset": 1}, headers=owner)
    assert page.status_code == 200
    assert page.json()["total"] == 2 and page.json()["items"][0]["source_reference"] == "line 3"
    assert "synthetic process.csv" not in client.get(url, headers=owner).text
    assert client.get(url + "?reveal=true", headers=owner).json()["items"] == [entry]
    assert "invoice.exe" not in client.get(records_url, headers=owner).text
    assert "invoice.exe" in client.get(records_url + "?reveal=true", headers=owner).text
    assert client.get(url, headers=other).status_code == 404
    assert client.get(records_url, headers=other).status_code == 404
    assert client.get(f"/api/cases/{other_case['id']}/evidence/{entry['id']}/records", headers=other).status_code == 404
    assert send_file(client, url, other).status_code == 404
    assert client.get(f"/api/cases/{case['id']}/activity", headers=owner).json()[0]["kind"] == "evidence_uploaded"

    with Session(engine_for(database_url())) as session:
        saved = session.get_one(EvidencePayload, UUID(entry["id"]))
        assert PROCESS_CSV not in saved.ciphertext
        data_key = aes_key_unwrap(bytes.fromhex(key), saved.wrapped_key)
        original = AESGCM(data_key).decrypt(saved.nonce, saved.ciphertext, evidence_aad(UUID(case["id"]), saved.upload_id))
        assert original == PROCESS_CSV


def test_intake_rejects_invalid_duplicate_and_oversized_files(client, monkeypatch):
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", token_hex(32))
    owner = investigator(client)
    case = new_case(client, owner)
    url = f"/api/cases/{case['id']}/evidence"
    assert send_file(client, url, owner, filename="unsupported.bin").status_code == 415
    assert send_file(client, url, owner, body=b"").status_code == 400
    assert send_file(client, url, owner, body=b"pid,pid\n4,5").status_code == 422
    assert send_file(client, url, owner, body=b"x" * (MAX_UPLOAD_BYTES + 1)).status_code == 413
    assert send_file(client, url, owner).status_code == 201
    assert send_file(client, url, owner, filename="copy.csv").status_code == 409
    assert client.get(url, headers=owner).json()["total"] == 1


def test_uploaded_filename_must_be_a_basename(client):
    owner = investigator(client)
    case = new_case(client, owner)
    url = f"/api/cases/{case['id']}/evidence"
    name = quote("exports/invoice.csv", safe="")
    response = send_file(client, url, owner, filename=name)
    assert response.status_code == 400
    assert client.get(url, headers=owner).json()["total"] == 0
