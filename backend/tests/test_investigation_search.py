from secrets import token_hex
from uuid import UUID

import pytest
from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.models import EvidencePayload, InvestigationMember
from test_auth import auth_environment, client
from test_cases import investigator, new_case
from test_evidence import send_file
from test_graph import INVOICE, graph_case, upload_sample


@pytest.fixture
def search_case(client, monkeypatch):
    monkeypatch.setenv("FORENSICS_EVIDENCE_KEY", token_hex(32))
    owner = investigator(client)
    case = new_case(client, owner)
    return owner, f"/api/cases/{case['id']}"


def search(client, owner, url, conditions=(), **filters):
    filters.setdefault("privacy", {"show_filenames": True, "show_locations": True, "show_network": True})
    response = client.post(url + "/search", headers=owner, json={
        "conditions": [{"field": field, "value": value, "mode": mode} for field, value, mode in conditions],
        **filters,
    })
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()


def test_search_matches_exact_partial_typed_values_and_time(client, search_case):
    owner, url = search_case
    uploads = {kind: upload_sample(client, owner, url, (filename, kind)) for filename, kind in INVOICE}
    exact_process = (
        ("filename", "INVOICE.EXE", "exact"),
        ("file_path", r"c:\downloads\invoice.exe", "exact"),
        ("process_id", "0x12d4", "exact"),
    )
    found = search(
        client, owner, url, exact_process, evidence_type="process_log",
        start_time="2026-12-07T15:44:03+05:30", end_time="2026-12-07T10:14:03Z",
    )
    [match] = found["direct"]
    assert found["connected"] == []
    assert match["record"]["upload_filename"] == "invoice-process.csv"
    assert match["record"]["source_reference"] == "line 2"
    assert [reason["value"] for reason in match["matches"]] == ["invoice.exe", r"C:\Downloads\invoice.exe", 4820]
    assert not search(client, owner, url, exact_process, end_time="2026-12-07T10:14:02Z")["direct"]

    lookups = (
        ("sha256", uploads["process_log"]["sha256"], "exact", "process_log"),
        ("evidence_id", uploads["network_log"]["id"], "exact", "network_log"),
        ("evidence_id", match["record"]["id"], "exact", "process_log"),
        ("ip_address", "203.0.113.18", "exact", "network_log"),
        ("url", "/downloads/invoice", "contains", "download"),
    )
    for field, value, mode, kind in lookups:
        [row] = search(client, owner, url, [(field, value, mode)])["direct"]
        assert row["record"]["kind"] == kind
        if field == "sha256":
            assert row["matches"][0]["scope"] == "upload"
    digest = "ACDE070D688285EC5025E47D96DFB73AE9DF6C2656245F2902E191F92E33008A"
    [file_match] = search(client, owner, url, [("sha256", digest, "exact")], evidence_type="file_metadata")["direct"]
    assert file_match["matches"][0]["scope"] == "record"


def test_partial_search_escapes_wildcards_and_ranks_whole_matches_first(client, search_case):
    owner, url = search_case
    sample = b"filename,timestamp\ninvoice,2026-12-07T10:00:00Z\ninvoice.exe,2026-12-07T11:00:00Z\ninvoice%_memo,2026-12-07T12:00:00Z\n"
    uploaded = send_file(client, url + "/evidence", owner, sample, "names.csv", "file_metadata")
    assert uploaded.status_code == 201, uploaded.text
    result = search(client, owner, url, [("filename", "INVOICE", "contains")])
    assert [row["record"]["title"] for row in result["direct"]] == ["invoice", "invoice%_memo", "invoice.exe"]
    [literal] = search(client, owner, url, [("filename", "%_", "contains")])["direct"]
    assert literal["record"]["title"] == "invoice%_memo"


def test_search_history_is_private_to_the_investigator_and_case(client, search_case):
    owner, url = search_case
    collaborator = investigator(client)
    condition = [{"field": "filename", "value": "invoice.exe"}]
    assert client.post(url + "/search", json={"conditions": condition}).status_code == 401
    assert client.post(url + "/search", headers=collaborator, json={"conditions": condition}).status_code == 404
    assert client.get(url + "/search/history", headers=collaborator).status_code == 404

    search(client, owner, url, [("filename", "invoice.exe", "exact")])
    collaborator_id = client.get("/api/auth/me", headers=collaborator).json()["id"]
    with Session(engine_for(database_url())) as session:
        session.add(InvestigationMember(
            investigation_id=UUID(url.rsplit("/", 1)[-1]), user_id=UUID(collaborator_id),
        ))
        session.commit()
    assert client.get(url + "/search/history", headers=collaborator).json() == []
    other_case = new_case(client, owner)
    assert client.get(f"/api/cases/{other_case['id']}/search/history", headers=owner).json() == []
    history = client.get(url + "/search/history", headers=owner)
    assert history.headers["cache-control"] == "no-store"
    [entry] = history.json()
    assert entry["criteria"]["conditions"] == [{"field": "filename", "value": None, "mode": "exact"}]
    assert entry["direct_count"] == entry["connected_count"] == 0


@pytest.mark.parametrize("body", [
    {},
    {"evidence_type": "process_log", "depth": 4},
    {"conditions": [{"field": "sha256", "value": "123"}]},
    {"conditions": [{"field": "evidence_id", "value": "not-a-uuid"}]},
    {"conditions": [{"field": "process_id", "value": "4820", "mode": "contains"}]},
    {"start_time": "2026-12-08T10:00:00Z", "end_time": "2026-12-07T10:00:00Z"},
    {"start_time": "2026-12-07T10:00:00"},
])
def test_invalid_searches_are_rejected_without_history(client, search_case, body):
    owner, url = search_case
    assert client.post(url + "/search", headers=owner, json=body).status_code == 422
    assert client.get(url + "/search/history", headers=owner).json() == []


def test_traversal_depth_reports_paths_and_leaves_unmatched_file_out(client, graph_case):
    owner, url = graph_case
    for sample in INVOICE:
        upload_sample(client, owner, url, sample)
    upload_sample(client, owner, url, ("invoice-unmatched-file.json", "file_metadata"))
    criteria = [("process_id", "4820", "exact")]
    pending = search(client, owner, url, criteria, evidence_type="process_log", depth=2)
    assert len(pending["direct"]) == 1 and pending["connected"] == [] and pending["graph_state"] == "pending"
    assert client.post(url + "/graph", headers=owner).status_code == 200

    for depth, expected_count in ((0, 0), (1, 2), (2, 3), (3, 3)):
        results = search(client, owner, url, criteria, evidence_type="process_log", depth=depth)
        [seed] = results["direct"]
        connected = results["connected"]
        assert len(connected) == expected_count
        assert all(row["record"]["upload_filename"] != "invoice-unmatched-file.json" for row in connected)
        assert all(row["path"][0]["parent"]["id"] == seed["record"]["id"] for row in connected)
        assert [len(row["path"]) for row in connected] == sorted(len(row["path"]) for row in connected)
        if depth >= 2:
            download = connected[-1]
            assert download["record"]["kind"] == "download"
            assert [step["kind"] for step in download["path"]] == ["executed_as", "saved_as"]
            assert all(not step["forward"] for step in download["path"])
    recent = client.get(url + "/search/history", headers=owner).json()
    assert recent[0]["criteria"]["depth"] == 3
    assert recent[0]["connected_count"] == 3


def test_search_excludes_failed_evidence_and_refuses_to_traverse_stale_graph(client, graph_case):
    owner, url = graph_case
    uploads = {kind: upload_sample(client, owner, url, (filename, kind)) for filename, kind in INVOICE}
    assert client.post(url + "/graph", headers=owner).status_code == 200
    failed = uploads["network_log"]["id"]
    with Session(engine_for(database_url())) as session:
        session.get_one(EvidencePayload, UUID(failed)).ciphertext = b"isolated integrity test fixture"
        session.commit()
    reply = client.post(f"{url}/evidence/{failed}/integrity", headers=owner)
    assert reply.json()["status"] == "failed"
    assert search(client, owner, url, evidence_type="network_log")["direct"] == []
    result = search(client, owner, url, evidence_type="process_log", depth=2)
    assert len(result["direct"]) == 1
    assert result["graph_state"] == "stale" and result["connected"] == []


def test_depth_zero_does_not_require_a_graph_store(client, search_case, monkeypatch):
    owner, url = search_case
    upload_sample(client, owner, url, INVOICE[2])
    monkeypatch.delenv("FORENSICS_NEO4J_URI", raising=False)
    direct_only = search(client, owner, url, evidence_type="process_log", depth=0)
    assert len(direct_only["direct"]) == 1 and direct_only["graph_state"] == "not_requested"
    fallback = search(client, owner, url, evidence_type="process_log", depth=1)
    assert fallback["direct"] == direct_only["direct"] and fallback["graph_state"] == "unavailable"
