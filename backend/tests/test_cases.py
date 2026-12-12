from test_auth import (
    administrator_login, auth_environment, client, login, new_registration, register_investigator,
)


def investigator(client):
    registration = new_registration()
    register_investigator(client, registration)
    return login(client, registration)


def new_case(client, headers, title="Invoice investigation", description="Synthetic browser records"):
    response = client.post("/api/cases", headers=headers, json={
        "title": title, "description": description, "status": "open",
    })
    assert response.status_code == 201, response.text
    return response.json()


def test_case_details_search_status_and_pagination(client):
    owner = investigator(client)
    first = new_case(client, owner)
    second = new_case(client, owner, "System records", "Process logs")
    assert first["reference"].startswith("INV-")
    assert first["reference"] != second["reference"]
    assert client.get(f"/api/cases/{first['id']}", headers=owner).json() == first

    reply = client.get("/api/cases", headers=owner, params={"q": first["reference"], "status": "open"})
    assert reply.json() == {"items": [first], "total": 1}
    assert reply.headers["cache-control"] == "no-store"
    assert client.get("/api/cases", headers=owner, params={"q": "browser"}).json()["items"] == [first]
    assert client.get("/api/cases", headers=owner, params={"status": "closed"}).json()["total"] == 0
    result = client.get("/api/cases", headers=owner, params={"limit": 1, "offset": 1})
    assert result.json() == {"items": [first], "total": 2}


def test_case_search_treats_apostrophes_and_pattern_characters_as_text(client):
    owner = investigator(client)
    literal = new_case(client, owner, "Analyst's 100%_review")
    new_case(client, owner, "Analyst's 100XYreview")
    result = client.get("/api/cases", headers=owner, params={"q": "'s 100%_review"})
    assert result.status_code == 200
    assert result.json() == {"items": [literal], "total": 1}


def test_case_updates_are_versioned_and_record_activity(client):
    owner = investigator(client)
    case = new_case(client, owner)
    url = f"/api/cases/{case['id']}"
    changes = {"title": "Updated investigation", "description": case["description"], "status": "in_progress"}
    response = client.put(url, headers=owner, json={**changes, "version": case["version"]})
    assert response.status_code == 200, response.text
    saved = response.json()
    assert saved["version"] == case["version"] + 1
    assert saved["status"] == "in_progress"
    assert client.put(url, headers=owner, json={**changes, "version": case["version"]}).status_code == 409
    assert client.put(url, headers=owner, json={**changes, "version": saved["version"]}).json() == saved

    events = client.get(url + "/activity", headers=owner).json()
    assert [event["kind"] for event in events] == ["updated", "created"]
    assert events[0]["previous_status"] == "open"
    assert events[0]["new_status"] == "in_progress"
    assert set(events[0]["changed_fields"]) == {"title", "status"}


def test_case_membership_is_checked_on_every_route(client):
    owner = investigator(client)
    other = investigator(client)
    admin = administrator_login(client)
    case = new_case(client, owner)
    url = f"/api/cases/{case['id']}"
    assert client.get("/api/cases").status_code == 401
    assert client.post("/api/cases", headers=admin, json={
        "title": "Test", "description": "", "status": "open",
    }).status_code == 403
    for headers in (other, admin):
        assert client.get("/api/cases", headers=headers).json() == {"items": [], "total": 0}
        assert client.get(url, headers=headers).status_code == 404
        assert client.get(url + "/activity", headers=headers).status_code == 404
        assert client.put(url, headers=headers, json={
            "title": "Other", "description": "", "status": "closed", "version": case["version"],
        }).status_code == 404
