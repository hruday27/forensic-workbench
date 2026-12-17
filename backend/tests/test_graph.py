import os
from pathlib import Path
from secrets import token_hex
from uuid import UUID

import pytest
from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.graph_rules import Artifact, related
from app.models import EvidencePayload
from test_auth import auth_environment, client
from test_cases import investigator, new_case
from test_evidence import send_file


SAMPLES = Path(__file__).resolve().parent / "fixtures"
INVOICE = (
    ("invoice-downloads.csv", "download"),
    ("invoice-file-metadata.json", "file_metadata"),
    ("invoice-process.csv", "process_log"),
    ("invoice-network.log", "network_log"),
)


@pytest.fixture
def graph_case(client, monkeypatch):
    if not os.environ.get("FORENSICS_NEO4J_URI") or not os.environ.get("FORENSICS_NEO4J_PASSWORD"):
        pytest.skip("Set the Neo4j connection settings to run the graph integration tests.")
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", token_hex(32))
    owner = investigator(client)
    case = new_case(client, owner)
    return owner, f"/api/cases/{case['id']}"


def upload_sample(client, owner, case_url, sample):
    filename, kind = sample
    response = send_file(client, case_url + "/evidence", owner, (SAMPLES / filename).read_bytes(), filename, kind)
    assert response.status_code == 201, response.text
    return response.json()


def test_neo4j_projects_real_uploads_and_preserves_rule_support(client, graph_case):
    owner, url = graph_case
    assert client.get(url + "/graph", headers=owner).json()["state"] == "empty"
    for sample in INVOICE:
        upload_sample(client, owner, url, sample)
    pending = client.get(url + "/graph", headers=owner)
    assert pending.status_code == 200, pending.text
    assert pending.json()["state"] == "pending"

    response = client.post(url + "/graph", headers=owner)
    assert response.status_code == 200, response.text
    masked = response.json()
    for value in ("invoice.exe", "invoice-process.csv", "WS-07", "F-021", "203.0.113.18", "P-046"):
        assert value not in response.text
    graph = client.get(url + "/graph?reveal=true", headers=owner).json()
    assert (graph["state"], graph["node_count"], graph["edge_count"]) == ("ready", 4, 3)
    lookup = {node["id"]: node for node in graph["nodes"]}
    assert {node["kind"] for node in lookup.values()} == {"download", "file_metadata", "process_log", "network_log"}
    links = {link["kind"]: link for link in graph["links"]}
    assert links["saved_as"]["support"]["file_instance_id"] == "F-021"
    assert links["saved_as"]["support"]["download_time"] == "2026-12-07T10:13:57+00:00"
    assert links["executed_as"]["confidence"] == "inferred"
    assert lookup[links["executed_as"]["source"]]["upload_filename"] == "invoice-file-metadata.json"
    assert lookup[links["executed_as"]["source"]]["source_reference"] == "#/records/0"
    assert lookup[links["executed_as"]["target"]]["upload_filename"] == "invoice-process.csv"
    assert lookup[links["executed_as"]["target"]]["source_reference"] == "line 2"
    assert links["opened_connection"]["support"]["process_instance_id"] == "P-046"
    assert links["opened_connection"]["support"]["process_time"] == "2026-12-07T10:14:03+00:00"
    assert lookup[links["opened_connection"]["target"]]["attributes"]["ip_address"] == "203.0.113.18"
    assert client.post(url + "/graph", headers=owner).json() == masked
    assert client.get(url + "/graph", headers=owner).json() == masked


def test_same_name_and_path_with_different_hash_stays_unlinked(client, graph_case):
    owner, url = graph_case
    for sample in INVOICE:
        upload_sample(client, owner, url, sample)
    original = client.post(url + "/graph", headers=owner).json()
    upload_sample(client, owner, url, ("invoice-unmatched-file.json", "file_metadata"))
    assert client.get(url + "/graph", headers=owner).json()["state"] == "stale"

    response = client.post(url + "/graph", headers=owner)
    assert response.status_code == 200, response.text
    graph = response.json()
    assert (graph["state"], graph["node_count"], graph["edge_count"]) == ("ready", 5, 3)
    assert graph["links"] == original["links"]
    revealed = client.get(url + "/graph?reveal=true", headers=owner).json()
    unmatched = next(node for node in revealed["nodes"] if node["upload_filename"] == "invoice-unmatched-file.json")
    assert unmatched["title"] == "invoice.exe"
    assert unmatched["attributes"]["file_instance_id"] == "F-099"
    assert all(unmatched["id"] not in (link["source"], link["target"]) for link in graph["links"])


def test_graph_hides_old_snapshots_after_upload_or_integrity_failure(client, graph_case):
    owner, url = graph_case
    suspect = upload_sample(client, owner, url, INVOICE[0])
    assert client.post(url + "/graph", headers=owner).json()["node_count"] == 1
    upload_sample(client, owner, url, INVOICE[1])
    latest = client.get(url + "/graph", headers=owner).json()
    assert latest["state"] == "stale" and latest["nodes"] == []
    assert client.post(url + "/graph", headers=owner).json()["edge_count"] == 1
    with Session(engine_for(database_url())) as session:
        payload = session.get_one(EvidencePayload, UUID(suspect["id"]))
        payload.ciphertext = b"test fixture"
        session.commit()
    verification = client.post(f"{url}/evidence/{suspect['id']}/integrity", headers=owner)
    assert verification.json()["status"] == "failed"
    latest = client.get(url + "/graph", headers=owner).json()
    assert latest["state"] == "stale" and latest["links"] == []
    rebuilt = client.post(url + "/graph", headers=owner).json()
    assert rebuilt["node_count"] == 1 and rebuilt["edge_count"] == 0
    assert rebuilt["nodes"][0]["kind"] == "file_metadata"


def test_graph_requires_case_membership(client, graph_case):
    owner, url = graph_case
    other = investigator(client)
    upload_sample(client, owner, url, INVOICE[0])
    assert client.post(url + "/graph", headers=owner).status_code == 200
    assert client.get(url + "/graph").status_code == 401
    assert client.get(url + "/graph", headers=other).status_code == 404
    assert client.post(url + "/graph", headers=other).status_code == 404


def test_graph_inspector_uses_current_upload_digest_and_access_policy(client, graph_case):
    owner, url = graph_case
    upload = upload_sample(client, owner, url, INVOICE[2])
    graph = client.post(url + "/graph", headers=owner).json()
    [node] = graph["nodes"]
    assert node["upload_sha256"] == upload["sha256"]
    assert node["original_access_enabled"] is False
    policy = client.put(f"{url}/evidence/{upload['id']}/original-access", headers=owner, json={"enabled": True})
    assert policy.status_code == 200
    updated = client.get(url + "/graph", headers=owner).json()
    assert updated["revision"] == graph["revision"]
    assert updated["nodes"][0]["original_access_enabled"] is True


def test_rule_engine_leaves_conflicting_and_ambiguous_records_unlinked():
    shared = {"host": "WS-07", "file_instance_id": "F-021"}
    download = Artifact("download", "u1", "download", "line 2", {
        **shared, "timestamp": "2026-12-07T10:13:57+00:00",
    })
    early_file = Artifact("file-a", "u2", "file_metadata", "line 1", {
        **shared, "timestamp": "2026-12-07T10:10:00+00:00",
    })
    later_file = Artifact("file-b", "u3", "file_metadata", "line 1", {
        **shared, "timestamp": "2026-12-07T10:14:00+00:00",
    })
    wrong_host = Artifact("file-c", "u4", "file_metadata", "line 1", {**shared, "host": "WS-08"})
    assert related([download, early_file, wrong_host]) == []
    assert related([download, early_file, later_file]) == []
    assert len(related([download, later_file])) == 1


@pytest.mark.parametrize(("changes", "matched"), [
    ({}, True),
    ({"process_instance_id": "P-047"}, False),
    ({"process_instance_id": ""}, False),
    ({"boot_id": "B-10"}, False),
    ({"host": "WS-08"}, False),
    ({"timestamp": "2026-12-07T10:14:02+00:00"}, False),
])
def test_network_rule_requires_process_identity_and_order(changes, matched):
    identity = {"host": "WS-07", "boot_id": "B-09", "process_instance_id": "P-046", "process_id": 4820}
    process = Artifact("process", "u1", "process_log", "line 2", {
        **identity, "timestamp": "2026-12-07T10:14:03+00:00",
    })
    connection = Artifact("connection", "u2", "network_log", "line 1", {
        **identity, "timestamp": "2026-12-07T10:14:04+00:00", **changes,
    })
    links = related([process, connection])
    if matched:
        assert len(links) == 1
        assert links[0].rule == "process_network_instance"
        assert links[0].support["connection_time"] == "2026-12-07T10:14:04+00:00"
        duplicate = Artifact("process-copy", "u3", "process_log", "line 2", process.attributes)
        assert related([process, duplicate, connection]) == []
    else:
        assert links == []


@pytest.mark.parametrize(("process_time", "matched"), [
    ("2026-12-07T10:13:57+00:00", False),
    ("2026-12-07T10:13:58+00:00", True),
    ("2026-12-08T10:13:58+00:00", True),
    ("2026-12-08T10:13:59+00:00", False),
    ("", False),
])
def test_execution_rule_requires_timestamps_within_window(process_time, matched):
    shared = {"host": "WS-07", "sha256": "a" * 64}
    file = Artifact("file", "u1", "file_metadata", "records[0]", {
        **shared, "file_path": r"C:\Downloads\invoice.exe", "timestamp": "2026-12-07T10:13:58+00:00",
    })
    process = Artifact("process", "u2", "process_log", "line 2", {
        **shared, "file_path": r"c:\downloads\INVOICE.EXE", "timestamp": process_time,
    })
    assert bool(related([file, process])) is matched
