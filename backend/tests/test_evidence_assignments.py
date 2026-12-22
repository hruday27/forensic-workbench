from test_auth import administrator_login, auth_environment, client, login, new_registration, register_investigator
from test_cases import new_case
from test_evidence import send_file
from test_graph import INVOICE, graph_case, upload_sample
from test_investigation_search import search
from test_integrity import stored_upload


def test_owner_keeps_case_and_new_uploads_when_last_file_is_revoked(client, stored_upload):
    owner, upload_url, upload_id, _ = stored_upload
    admin = administrator_login(client)
    case = upload_url.split("/evidence/")[0]
    details = client.get(case, headers=owner).json()
    profile = client.get("/api/auth/me", headers=owner).json()
    email = profile["email"]
    cases = client.get("/api/admin/cases", headers=admin, params={"q": details["reference"]}).json()
    assert cases[0]["owner_email"] == email
    assignments = f"/api/admin/cases/{details['id']}/assignments"
    target = f"{assignments}/{upload_id}"
    page = client.get(assignments, headers=admin, params={"email": email}).json()
    assert page["is_owner"] and page["full_access"] and page["items"][0]["assigned"]
    assert client.get(assignments, headers=owner, params={"email": email}).status_code == 403
    revoke = {"email": email, "assigned": False}
    for _ in range(2):
        result = client.put(target, headers=admin, json=revoke)
        assert result.status_code == 200 and result.json()["assigned"] is False
    assert client.get(case + "/evidence", headers=owner).json() == {"items": [], "total": 0}
    assert client.get(case, headers=owner).json()["owner_restricted"]
    assert client.get("/api/cases", headers=owner).json()["items"] == [details]
    assert client.get("/api/dashboard", headers=owner).json()["uploads"] == 0
    assert client.get(case + "/audit", headers=owner).status_code == 403
    assert client.get(case + "/activity", headers=owner).json() == []
    assert client.put(case, headers=owner, json={
        "title": "Update under restricted access", "description": details["description"],
        "status": "in_progress", "version": details["version"],
    }).status_code == 200
    other = upload_sample(client, owner, case, INVOICE[0])
    assert [row["id"] for row in client.get(case + "/evidence", headers=owner).json()["items"]] == [other["id"]]
    restore = {"email": email, "assigned": True}
    assert client.put(target, headers=owner, json=restore).status_code == 403
    for _ in range(2):
        assert client.put(target, headers=admin, json=restore).json()["assigned"] is True
    assert client.get(case + "/evidence", headers=owner).json()["total"] == 2
    assert client.get(case + "/audit/verify", headers=owner).json()["intact"]
    events = client.get("/api/admin/audit", headers=admin).json()
    assert [row["action"] for row in events if row["evidence_id"] == str(upload_id)] == [
        "evidence.assign", "evidence.revoke",
    ]


def test_owner_revocation_removes_derived_data_and_preserves_other_permissions(client, graph_case):
    owner, case = graph_case
    admin = administrator_login(client)
    email = client.get("/api/auth/me", headers=owner).json()["email"]
    uploads = [upload_sample(client, owner, case, sample)["id"] for sample in INVOICE]
    download, metadata, process, network = uploads
    assignments = f"/api/admin/cases/{case.split('/')[-1]}/assignments"
    evidence = f"{case}/evidence/{process}"

    def access(upload, enabled, target=email):
        result = client.put(f"{assignments}/{upload}", headers=admin, json={"email": target, "assigned": enabled})
        assert result.status_code == 200 and result.json()["assigned"] is enabled

    reviewer = new_registration()
    register_investigator(client, reviewer)
    colleague = login(client, reviewer)
    access(process, True, reviewer["email"])
    assert client.put(evidence + "/original-access", headers=owner, json={"enabled": True}).status_code == 200
    before = client.post(case + "/graph", headers=owner).json()
    assert before["node_count"] == 4
    search(client, owner, case, [("evidence_id", process, "exact")], depth=2)
    saved = client.get(case + "/search/history", headers=owner).json()[0]["id"]
    report = client.post(case + "/reports", headers=owner, json={"search_id": saved}).json()
    access(process, False)
    for suffix in ("/records?reveal=true", "/protection", "/integrity", "/original-access"):
        assert client.get(evidence + suffix, headers=owner).status_code == 404
    assert client.post(evidence + "/integrity", headers=owner).status_code == 404
    assert client.post(evidence + "/original", headers=owner).status_code == 404
    assert client.put(evidence + "/original-access", headers=owner, json={"enabled": True}).status_code == 404
    assert client.post(evidence + "/original", headers=colleague).status_code == 200
    assert client.get(f"{case}/evidence/{download}/original-access", headers=owner).json()["can_manage"]
    assert client.get(case + "/search/history", headers=owner).json() == []
    assert client.post(f"{case}/search/history/{saved}/rerun", headers=owner, json={}).status_code == 404
    assert client.get(f"{case}/reports/{report['id']}", headers=owner).status_code == 404
    assert client.post(f"{case}/reports/{report['id']}/export/pdf", headers=owner).status_code == 404
    assert client.get(case + "/graph/timeline", headers=owner, params={"revision": before["revision"]}).status_code == 409
    graph = client.post(case + "/graph", headers=owner).json()
    assert {row["upload_id"] for row in graph["nodes"]} == {download, metadata, network}
    assert graph["edge_count"] == 1
    assert client.get("/api/dashboard", headers=owner).json()["graph"]["artifacts"] == 3
    assert not search(client, owner, case, [("evidence_id", process, "exact")])["direct"]
    found = search(client, owner, case, [("evidence_id", download, "exact")], depth=3)
    assert {row["record"]["upload_id"] for row in found["connected"]} == {metadata}
    restricted_search = client.get(case + "/search/history", headers=owner).json()[0]["id"]
    access(process, True)
    assert client.get(case + "/graph", headers=owner).json()["node_count"] == 4
    assert client.get("/api/dashboard", headers=owner).json()["graph"]["artifacts"] == 4
    assert client.get(f"{case}/reports/{report['id']}", headers=owner).status_code == 200
    access(metadata, False)
    assert client.post(f"{case}/search/history/{restricted_search}/rerun", headers=owner, json={}).status_code == 404
    access(network, False)
    access(metadata, True)
    assert {row["id"] for row in client.get(case + "/evidence", headers=owner).json()["items"]} == {
        download, metadata, process,
    }
    assert client.get(case + "/audit", headers=owner).status_code == 403


def test_admin_can_share_selected_logs_and_revoke_derived_access(client, graph_case):
    owner, case = graph_case
    case_id = case.rsplit("/", 1)[-1]
    admin = administrator_login(client)
    registration = new_registration()
    investigator = register_investigator(client, registration)
    colleague = login(client, registration)
    email = registration["email"]
    admin_url = f"/api/admin/cases/{case_id}/assignments"
    uploads = {kind: upload_sample(client, owner, case, (name, kind))["id"] for name, kind in INVOICE}
    download, file_metadata, process = (uploads[kind] for kind in ("download", "file_metadata", "process_log"))
    original = f"{case}/evidence/{process}"

    def assign(upload_id, assigned=True, headers=admin):
        return client.put(f"{admin_url}/{upload_id}", headers=headers, json={"email": email, "assigned": assigned})

    assert client.get(case, headers=colleague).status_code == 404
    assert client.get(case + "/evidence", headers=admin).status_code == 404
    assert client.get(admin_url, headers=owner, params={"email": email}).status_code == 403
    assert assign(download, headers=owner).status_code == 403
    other = new_case(client, owner)
    other_file = upload_sample(client, owner, f"/api/cases/{other['id']}", INVOICE[0])["id"]
    assert assign(other_file).status_code == 404
    assert client.put(original + "/original-access", headers=owner, json={"enabled": True}).status_code == 200
    assert client.post(case + "/graph", headers=owner).json()["edge_count"] == 3

    for upload_id in (download, file_metadata, file_metadata):
        response = assign(upload_id)
        assert response.status_code == 200, response.text
        assert response.json()["assigned"] is True
    rows = client.get(admin_url, headers=admin, params={"email": email}).json()["items"]
    assert {item["id"] for item in rows if item["assigned"]} == {download, file_metadata}
    assert client.get(case, headers=colleague).json()["assigned_only"] is True
    assert client.get(case + "/activity", headers=colleague).json() == []
    assert client.get(case + "/audit", headers=colleague).status_code == 403
    assert send_file(client, case + "/evidence", colleague).status_code == 403
    assert {item["id"] for item in client.get(case + "/evidence", headers=colleague).json()["items"]} == {
        download, file_metadata,
    }
    for suffix in ("/records", "/protection", "/integrity", "/original-access"):
        assert client.get(original + suffix, headers=colleague).status_code == 404
    assert client.post(original + "/original", headers=colleague).status_code == 404
    assert client.get(f"{case}/evidence/{download}/records", headers=colleague).status_code == 200

    projection = client.post(case + "/graph", headers=colleague)
    assert projection.status_code == 200, projection.text
    graph = projection.json()
    assert (graph["node_count"], graph["edge_count"]) == (2, 1)
    timeline = client.get(case + "/graph/timeline", headers=colleague, params={"revision": graph["revision"]})
    assert {row["upload_id"] for row in timeline.json()["items"]} == {download, file_metadata}
    assert not search(client, colleague, case, [("evidence_id", process, "exact")])["direct"]
    found = search(client, colleague, case, [("evidence_id", download, "exact")], depth=3)
    assert {item["record"]["upload_id"] for item in found["connected"]} == {file_metadata}
    history = client.get(case + "/search/history", headers=colleague).json()
    search_id = history[0]["id"]
    generated = client.post(case + "/reports", headers=colleague, json={"search_id": search_id})
    assert generated.status_code == 201, generated.text
    report_id = generated.json()["id"]
    assert client.get("/api/dashboard", headers=colleague).json()["uploads"] == 2

    assert assign(file_metadata, False).json()["assigned"] is False
    assert client.get(case + "/graph", headers=colleague).json()["state"] == "stale"
    assert client.get(case + "/graph/timeline", headers=colleague, params={"revision": graph["revision"]}).status_code == 409
    assert client.get(case + "/search/history", headers=colleague).json() == []
    assert client.post(f"{case}/search/history/{search_id}/rerun", headers=colleague, json={}).status_code == 404
    assert client.get(case + "/reports", headers=colleague).json() == []
    assert client.get(f"{case}/reports/{report_id}", headers=colleague).status_code == 404
    assert client.post(f"{case}/reports/{report_id}/export/json", headers=colleague).status_code == 404
    assert client.get(case + "/graph", headers=owner).json()["edge_count"] == 3
    assert assign(download, False).status_code == 200
    assert client.get(case, headers=colleague).status_code == 404
    assert client.get("/api/cases", headers=colleague).json()["total"] == 0
    data = client.get("/api/admin/audit", headers=admin).json()
    changes = [row["action"] for row in data if row["case_id"] == case_id and row["reason"] == investigator["id"]]
    assert changes == ["evidence.revoke", "evidence.revoke", "evidence.assign", "evidence.assign"]
