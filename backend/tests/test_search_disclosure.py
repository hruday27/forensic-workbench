from uuid import UUID

from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.models import InvestigationMember, InvestigationQuery
from test_auth import administrator_login, auth_environment, client
from test_cases import investigator, new_case
from test_graph import INVOICE, graph_case, upload_sample
from test_investigation_search import search, search_case


PROCESS = [("process_id", "4820", "exact")]


def test_protected_selection_masks_paths_and_titles_and_flags_inferred_links(client, graph_case):
    owner, url = graph_case
    for sample in INVOICE:
        upload_sample(client, owner, url, sample)
    upload_sample(client, owner, url, ("invoice-unmatched-file.json", "file_metadata"))
    assert client.post(url + "/graph", headers=owner).status_code == 200
    query = {"conditions": [{"field": "process_id", "value": "4820"}], "evidence_type": "process_log", "depth": 2}
    response = client.post(url + "/search", headers=owner, json=query)
    assert response.status_code == 200, response.text
    masked = response.json()
    assert masked["disclosure"] == {"needs_review": 2, "outside_selection": 1, "revealed": []}
    assert len(masked["direct"]) == 1 and len(masked["connected"]) == 3
    by_kind = {row["record"]["kind"]: row for row in masked["connected"]}
    assert not by_kind["network_log"]["needs_review"]
    assert by_kind["file_metadata"]["needs_review"] and by_kind["download"]["needs_review"]
    assert by_kind["network_log"]["record"]["preview"] == {"ip_address": None, "port": None}
    assert by_kind["download"]["record"]["preview"] == {"file_path": None, "url": None}
    assert set(by_kind["network_log"]["path"][0]["child"]) == {"id", "title", "kind"}
    for raw in ("203.0.113.18", "invoice.exe", "invoice-unmatched-file.json", "Downloads", "example.com"):
        assert raw not in response.text

    network_only = search(
        client, owner, url, PROCESS, evidence_type="process_log", depth=2, privacy={"show_network": True},
    )
    assert network_only["disclosure"]["revealed"] == ["show_network"]
    network = next(row["record"] for row in network_only["connected"] if row["record"]["kind"] == "network_log")
    assert network["title"] == "203.0.113.18:443"
    assert network["preview"] == {"ip_address": "203.0.113.18", "port": 443}
    assert network["upload_filename"] is None
    assert network_only["direct"][0]["record"]["preview"]["file_path"] is None

    recent = client.get(url + "/search/history", headers=owner).json()
    assert recent[0]["disclosure"]["revealed"] == ["show_network"]
    assert recent[1]["disclosure"]["revealed"] == []
    assert "203.0.113.18" not in str(recent)
    with Session(engine_for(database_url())) as session:
        saved = session.get_one(InvestigationQuery, UUID(recent[0]["id"]))
        assert saved.disclosure["direct_ids"] == [network_only["direct"][0]["record"]["id"]]
        assert len(saved.disclosure["connected_ids"]) == 3


def test_hidden_search_condition_can_be_replayed_without_returning_its_value(client, search_case):
    owner, url = search_case
    upload_sample(client, owner, url, INVOICE[3])
    condition = [("ip_address", "203.0.113.18", "exact")]
    exposed = search(client, owner, url, condition, privacy={"show_network": True})
    assert exposed["direct"][0]["matches"][0]["value"] == "203.0.113.18"
    [saved] = client.get(url + "/search/history", headers=owner).json()
    assert saved["criteria"]["conditions"] == [{"field": "ip_address", "mode": "exact", "value": None}]
    assert saved["disclosure"]["revealed"] == ["show_network"]
    replay_url = f"{url}/search/history/{saved['id']}/rerun"
    replay = client.post(replay_url, headers=owner, json={})
    assert replay.status_code == 200, replay.text
    assert replay.json()["direct"][0]["matches"][0]["value"] is None
    assert replay.json()["disclosure"]["revealed"] == []
    assert "203.0.113.18" not in replay.text
    assert client.post(replay_url, json={}).status_code == 401
    collaborator = investigator(client)
    add_member(client, collaborator, url)
    assert client.post(replay_url, headers=collaborator, json={}).status_code == 404
    other = new_case(client, owner)
    assert client.post(f"/api/cases/{other['id']}/search/history/{saved['id']}/rerun", headers=owner, json={}).status_code == 404


def add_member(client, principal, url):
    user_id = client.get("/api/auth/me", headers=principal).json()["id"]
    with Session(engine_for(database_url())) as session:
        session.add(InvestigationMember(investigation_id=UUID(url.rsplit("/", 1)[-1]), user_id=UUID(user_id)))
        session.commit()


def test_revealing_sensitive_fields_requires_case_membership_and_investigator_role(client, search_case):
    owner, url = search_case
    upload_sample(client, owner, url, INVOICE[3])
    outsider = investigator(client)
    administrator = administrator_login(client)
    body = {"evidence_type": "network_log", "privacy": {"show_network": True}}
    assert client.post(url + "/search", headers=outsider, json=body).status_code == 404
    add_member(client, administrator, url)
    assert client.post(url + "/search", headers=administrator, json=body).status_code == 403
    masked = search(client, administrator, url, evidence_type="network_log", privacy={})
    assert len(masked["direct"]) == 1 and masked["direct"][0]["record"]["title"] is None


def test_preview_disclosure_is_scoped_audited_and_rejects_stale_timeline(client, graph_case):
    owner, url = graph_case
    upload = upload_sample(client, owner, url, INVOICE[2])
    outsider = investigator(client)
    admin = administrator_login(client)
    add_member(client, admin, url)
    graph = client.post(url + "/graph", headers=owner).json()
    timeline = url + "/graph/timeline?revision=" + graph["revision"]
    for path, action in (
        (url + "/evidence", "evidence.names"),
        (f"{url}/evidence/{upload['id']}/records", "evidence.reveal"),
        (url + "/graph", "graph.reveal"),
        (timeline, "timeline.reveal"),
    ):
        assert "invoice" not in client.get(path, headers=owner).text
        visible = path + ("&" if "?" in path else "?") + "reveal=true"
        assert client.get(visible, headers=outsider).status_code == 404
        assert client.get(visible, headers=admin).status_code == 403
        assert "invoice" in client.get(visible, headers=owner).text
        entries = client.get(url + "/audit?limit=2", headers=owner).json()
        assert [(item["action"], item["outcome"]) for item in entries] == [(action, "allowed"), (action, "denied")]
    upload_sample(client, owner, url, INVOICE[1])
    assert client.get(timeline, headers=owner).status_code == 409
    assert client.get(url + "/audit/verify", headers=owner).json()["intact"]


def test_history_from_before_disclosure_migration_still_replays(client, search_case):
    owner, url = search_case
    process = upload_sample(client, owner, url, INVOICE[2])
    user_id = client.get("/api/auth/me", headers=owner).json()["id"]
    with Session(engine_for(database_url()), expire_on_commit=False) as session:
        old = InvestigationQuery(
            investigation_id=UUID(url.rsplit("/", 1)[-1]), actor_id=UUID(user_id),
            criteria={"conditions": [{"field": "process_id", "mode": "exact", "value": "4820"}], "depth": 0},
            direct_count=1, connected_count=0,
        )
        session.add(old)
        session.commit()
    [entry] = client.get(url + "/search/history", headers=owner).json()
    assert entry["disclosure"] is None
    assert entry["criteria"]["conditions"][0]["value"] == "4820"
    result = client.post(f"{url}/search/history/{old.id}/rerun", headers=owner, json={})
    assert result.status_code == 200, result.text
    assert result.json()["direct"][0]["record"]["upload_id"] == process["id"]
    assert result.json()["direct"][0]["record"]["upload_filename"] is None
