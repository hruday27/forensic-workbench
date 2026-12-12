from uuid import UUID

from sqlalchemy.orm import Session

from app.database import database_url, engine_for
from app.models import EvidencePayload
from app.report_pdf import moment
from test_auth import auth_environment, client
from test_cases import investigator, new_case
from test_graph import INVOICE, graph_case, upload_sample
from test_original_access import add_member


def test_pdf_timestamp_uses_indian_standard_time():
    assert moment("2026-12-07T10:14:03Z") == "07 Dec 2026 15:44:03 IST"
    assert moment("2026-12-07T21:00:00Z") == "08 Dec 2026 02:30:00 IST"


def report_fixture(client, owner, case_url):
    for sample in INVOICE:
        upload_sample(client, owner, case_url, sample)
    assert client.post(case_url + "/graph", headers=owner).status_code == 200
    result = client.post(case_url + "/search", headers=owner, json={
        "conditions": [{"field": "process_id", "value": "4820"}],
        "evidence_type": "process_log", "depth": 2,
        "privacy": {"show_filenames": True, "show_network": True},
    })
    assert result.status_code == 200 and "203.0.113.18" in result.text
    [search] = client.get(case_url + "/search/history", headers=owner).json()
    return {"search_id": search["id"], "conclusions": "Review the inferred relationship before drawing a conclusion."}


def test_report_replays_saved_search_with_protected_findings_and_exports_identical_snapshot(client, graph_case):
    owner, url = graph_case
    options = report_fixture(client, owner, url)
    response = client.post(url + "/reports", headers=owner, json=options)
    assert response.status_code == 201, response.text
    report = response.json()
    assert report["conclusions"] == options["conclusions"]
    assert len(report["findings"]["direct"]) == 1
    assert len(report["findings"]["connected"]) == 3
    assert len(report["integrity"]) == 4
    assert any(step["explanation"] for row in report["findings"]["connected"] for step in row["path"])
    assert "203.0.113.18" not in response.text and "invoice-process.csv" not in response.text
    assert client.get(url + "/reports", headers=owner).json()[0]["id"] == report["id"]
    saved = f"{url}/reports/{report['id']}"
    assert client.get(saved, headers=owner).json() == report
    json_export = client.post(saved + "/export/json", headers=owner)
    assert json_export.json() == report and json_export.headers["cache-control"] == "no-store"
    pdf = client.post(saved + "/export/pdf", headers=owner)
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-") and "attachment" in pdf.headers["content-disposition"]
    events = client.get(url + "/audit", headers=owner).json()
    assert {(row["action"], row["reason"]) for row in events[:3]} == {
        ("report.generate", "protected_snapshot"), ("report.export", "json"), ("report.export", "pdf"),
    }


def test_report_and_saved_search_access_remain_personal_within_case(client, graph_case):
    owner, url = graph_case
    options = report_fixture(client, owner, url)
    created = client.post(url + "/reports", headers=owner, json=options)
    assert created.status_code == 201, created.text
    report = created.json()
    saved = f"{url}/reports/{report['id']}"
    assert client.get(saved).status_code == 401
    colleague = investigator(client)
    add_member(client, url + "/evidence/any", colleague)
    assert client.get(url + "/reports", headers=colleague).json() == []
    assert client.post(url + "/reports", headers=colleague, json=options).status_code == 404
    assert client.get(saved, headers=colleague).status_code == 404
    assert client.post(saved + "/export/pdf", headers=colleague).status_code == 404
    other = new_case(client, owner)
    assert client.get(f"/api/cases/{other['id']}/reports/{report['id']}", headers=owner).status_code == 404


def test_report_requires_regeneration_after_selected_evidence_fails_integrity(client, graph_case):
    owner, url = graph_case
    options = report_fixture(client, owner, url)
    report = client.post(url + "/reports", headers=owner, json=options).json()
    failed_id = report["findings"]["direct"][0]["record"]["upload_id"]
    with Session(engine_for(database_url())) as session:
        session.get_one(EvidencePayload, UUID(failed_id)).ciphertext = b"isolated integrity test"
        session.commit()
    assert client.post(f"{url}/evidence/{failed_id}/integrity", headers=owner).json()["status"] == "failed"
    saved = f"{url}/reports/{report['id']}"
    assert client.get(saved, headers=owner).status_code == 409
    assert client.post(saved + "/export/pdf", headers=owner).status_code == 409
    fresh = client.post(url + "/reports", headers=owner, json=options).json()
    assert fresh["findings"]["direct"] == [] and fresh["id"] != report["id"]
