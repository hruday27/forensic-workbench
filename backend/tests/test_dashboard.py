from uuid import UUID

from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.models import EvidencePayload
from test_auth import auth_environment, client
from test_cases import investigator, new_case
from test_graph import INVOICE, graph_case, upload_sample
from test_integrity import stored_upload


def test_dashboard_counts_scoped_cases_evidence_and_activity(client, stored_upload):
    owner, upload, _, _ = stored_upload
    other = investigator(client)
    new_case(client, other, "Other investigator's case")
    assert client.get("/api/dashboard").status_code == 401
    mine = client.get("/api/dashboard", headers=owner)
    assert mine.status_code == 200, mine.text
    assert mine.headers["cache-control"] == "no-store"
    stats = mine.json()
    assert stats["investigations"] == {"open": 1, "in_progress": 0, "closed": 0}
    assert (stats["uploads"], stats["processed_records"], stats["pending_uploads"]) == (1, 2, 0)
    assert stats["integrity"] == {"unchecked": 1}
    assert [row["kind"] for row in stats["activity"]] == ["evidence_uploaded", "created"]
    assert {row["case_id"] for row in stats["activity"]} == {stats["recent_cases"][0]["id"]}
    other_stats = client.get("/api/dashboard", headers=other).json()
    assert other_stats["uploads"] == other_stats["processed_records"] == 0
    assert other_stats["recent_cases"][0]["title"] == "Other investigator's case"
    assert client.post(upload + "/integrity", headers=owner).status_code == 201
    assert client.get("/api/dashboard", headers=owner).json()["integrity"] == {"verified": 1}


def test_dashboard_graph_readiness_and_failed_integrity_stay_current(client, graph_case):
    owner, url = graph_case
    uploads = [upload_sample(client, owner, url, sample) for sample in INVOICE]
    assert client.get("/api/dashboard", headers=owner).json()["graph"] == {
        "ready": 0, "pending": 1, "stale": 0, "artifacts": 0, "relationships": 0,
    }
    assert client.post(url + "/graph", headers=owner).status_code == 200
    assert client.get("/api/dashboard", headers=owner).json()["graph"] == {
        "ready": 1, "pending": 0, "stale": 0, "artifacts": 4, "relationships": 3,
    }
    upload_id = UUID(uploads[0]["id"])
    with Session(engine_for(database_url())) as session:
        session.get_one(EvidencePayload, upload_id).ciphertext = b"integrity test fixture"
        session.commit()
    check = client.post(f"{url}/evidence/{upload_id}/integrity", headers=owner)
    assert check.json()["status"] == "failed"
    stats = client.get("/api/dashboard", headers=owner).json()
    assert stats["integrity"] == {"failed": 1, "unchecked": 3}
    assert stats["graph"] == {"ready": 0, "pending": 0, "stale": 1, "artifacts": 0, "relationships": 0}


def test_dashboard_keeps_postgres_counts_when_graph_service_is_unavailable(client, stored_upload, monkeypatch):
    owner, _, _, _ = stored_upload
    monkeypatch.delenv("FORENSICS_NEO4J_URI", raising=False)
    result = client.get("/api/dashboard", headers=owner)
    assert result.status_code == 200, result.text
    assert result.json()["graph"] is None
    assert result.json()["processed_records"] == 2
