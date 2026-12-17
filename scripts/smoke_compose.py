"""Exercise a running Workbench deployment with a synthetic account and case."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from secrets import token_urlsafe
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4


SAMPLES = Path(__file__).resolve().parents[1] / "backend" / "tests" / "fixtures"
INVOICE = {
    "download": "invoice-downloads.csv",
    "file_metadata": "invoice-file-metadata.json",
    "process_log": "invoice-process.csv",
    "network_log": "invoice-network.log",
}


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def check_workstations(request):
    files = {
        "BrowserHistory.csv": "browser_history", "Downloads.csv": "download",
        "FileInventory.json": "file_metadata", "ProcessCreation.csv": "process_log",
        "NetworkConnections.jsonl": "network_log", "WindowsEvents.csv": "system_log",
        "SecurityEvents.csv": "system_log",
    }
    for folder, counts in (("Normal", (58, 36)), ("Suspicious", (71, 46))):
        case = request("/api/cases", method="POST", data={
            "title": f"Synthetic workstation - {folder}", "description": "Deployment test", "status": "open",
        }, status=201)
        url = f"/api/cases/{case['id']}"
        for filename, kind in files.items():
            body = (Path(__file__).resolve().parents[1] / "samples" / folder / filename).read_bytes()
            upload = request(url + "/evidence", method="POST", data=body, headers={
                "Content-Type": "application/octet-stream", "X-Evidence-Name": filename, "X-Evidence-Type": kind,
            }, status=201)
            require(upload["warning_count"] == 0, f"Unexpected parsing warning in {filename}")
            check = request(f"{url}/evidence/{upload['id']}/integrity", method="POST", status=201)
            require(check["status"] == "verified", "Stored bytes did not verify")
        graph = request(url + "/graph", method="POST")
        require((graph["node_count"], graph["edge_count"]) == counts, f"Unexpected {folder} graph")
        require(len({link["kind"] for link in graph["links"]}) == 7, "Missing relationship type")
        flagged = 5 if folder == "Suspicious" else 0
        require(graph["flagged_count"] == flagged, "Unexpected flagged count")
        timeline_url = url + "/graph/timeline?revision=" + graph["revision"]
        timeline = request(timeline_url + "&limit=100")
        times = [row["attributes"]["timestamp"] for row in timeline["items"]]
        require(len(times) == counts[0] and times == sorted(times), "Timeline order mismatch")
        protected = json.dumps([graph, timeline])
        for marker in ("Payroll-Statement", "203.0.113.77", "ProcessCreation.csv", "Firefox Installer", "192.0.2.11",
                       "outlook.cloud.microsoft", "payroll-docs.test", "10.10.4.58", "NORTHWIND", "arjun", "meera",
                       "S-1-5-32-544"):
            require(marker not in protected, "Unmasked graph or timeline data")
        review = request(timeline_url + "&flagged=true&reveal=true")
        require(review["total"] == flagged, "Review count mismatch")
        if flagged:
            require([item["title"] for item in review["items"][:2]] == ["Payroll-Statement.pdf.exe", "powershell.exe"],
                    "Unexpected flagged items")
            require(len(review["items"][1]["review"]) == 2, "Missing network reason")
            login, administrator, log_clear = review["items"][2:]
            require([row["attributes"]["event_id"] for row in (login, administrator, log_clear)] == ["4624", "4732", "1102"],
                    "Missing Windows Security review flags")
            require(login["attributes"]["target_account"] == "arjun", "Account did not reveal")
            require(len(login["review_sources"]) == 5, "Missing supporting failed sign-ins")
            rows_by_id = {row["id"]: row for row in timeline["items"]}
            for source in login["review_sources"]:
                source_row = rows_by_id[source["id"]]
                require(source["upload_id"] == source_row["upload_id"] and
                        source["source_reference"] == source_row["source_reference"] and
                        source_row["attributes"]["event_id"] == "4625", "Invalid sign-in source row")
            sign_in_graph = request(url + "/graph?center=" + login["id"])
            require(sign_in_graph["nodes"][0]["review_sources"] == login["review_sources"],
                    "Graph did not expose the same supporting source references")
            centered = request(url + "/graph?center=" + review["items"][1]["id"] + "&reveal=true")
            require(centered["nodes"][0]["title"] == "powershell.exe", "Selected record missing from graph")
        result = request(url + "/search", method="POST", data={
            "conditions": [{"field": "process_id", "value": "7924"}], "evidence_type": "process_log", "depth": 1,
        })
        expected = (1, 5) if folder == "Suspicious" else (0, 0)
        require((len(result["direct"]), len(result["connected"])) == expected, "Unexpected process neighborhood")
        require("203.0.113.77" not in json.dumps(result), "Masked destination leak")
        if folder == "Suspicious":
            history = request(url + "/search/history")
            report = request(url + "/reports", method="POST", data={"search_id": history[0]["id"]}, status=201)
            pdf = request(f"{url}/reports/{report['id']}/export/pdf", method="POST", raw=True)
            require(pdf.startswith(b"%PDF-"), "Workstation PDF failed")
            for field, value, hits in [("parent_process_id", "7836", 1), ("event_id", "22", 3), ("port", "8443", 2)]:
                found = request(url + "/search", method="POST", data={
                    "conditions": [{"field": field, "value": value}, {"field": "host", "value": "laptop-ops14"}],
                })
                require(len(found["direct"]) == hits, f"Unexpected {field} results")
                require("laptop-ops14" not in json.dumps(found).lower(), "Computer name leaked")
        require(request(url + "/audit/verify")["intact"], "Audit chain failed")
        print(f"{folder} passed: {counts[0]} records, {counts[1]} links, process search {expected}.")


def smoke(origin, workstations=False):
    auth = {}

    def request(path, *, method="GET", data=None, headers=None, status=200, raw=False, content_type=None):
        outgoing = {**auth, **(headers or {})}
        if isinstance(data, dict):
            data = json.dumps(data).encode()
            outgoing["Content-Type"] = "application/json"
        try:
            with urlopen(Request(origin + path, method=method, data=data, headers=outgoing), timeout=45) as response:
                observed, body, response_headers = response.status, response.read(), response.headers
        except HTTPError as error:
            observed, body, response_headers = error.code, error.read(), error.headers
        require(observed == status, f"{method} {path} returned HTTP {observed}, expected {status}")
        if content_type is not None:
            observed_type = response_headers.get_content_type()
            require(observed_type == content_type, f"{path} returned {observed_type}, expected {content_type}")
        return body if raw else json.loads(body)

    health = request("/api/health")
    require(health == {"status": "ok", "service": "forensic-workbench"}, "Unexpected API health response")
    dashboard = request("/dashboard", raw=True)
    require(b'<div id="root"></div>' in dashboard, "Dashboard did not return the React page")

    credentials = {"email": f"compose-smoke-{uuid4().hex}@example.com", "password": token_urlsafe(24)}
    request("/api/auth/register", method="POST", data={**credentials, "display_name": "Compose Smoke"}, status=201)
    login = request("/api/auth/login", method="POST", data=credentials)
    auth["Authorization"] = f"Bearer {login['access_token']}"
    case = request("/api/cases", method="POST", data={
        "title": "Synthetic deployment smoke", "description": "Invoice sample", "status": "open",
    }, status=201)
    url = f"/api/cases/{case['id']}"
    uploads = {}
    for artifact, name in INVOICE.items():
        body = (SAMPLES / name).read_bytes()
        upload = request(url + "/evidence", method="POST", data=body, headers={
            "Content-Type": "application/octet-stream", "X-Evidence-Name": name, "X-Evidence-Type": artifact,
        }, status=201)
        require(upload["sha256"] == sha256(body).hexdigest(), "Upload fingerprint mismatch")
        uploads[artifact] = upload["id"]

    graph = request(url + "/graph", method="POST")
    require((graph["state"], graph["node_count"], graph["edge_count"]) == ("ready", 4, 3), "Unexpected graph")
    original_path = f"{url}/evidence/{uploads['process_log']}"
    check = request(original_path + "/integrity", method="POST", status=201)
    require(check["status"] == "verified", "Integrity verification did not pass")
    request(original_path + "/original", method="POST", status=403)
    result = request(url + "/search", method="POST", data={
        "conditions": [{"field": "process_id", "value": "4820"}], "evidence_type": "process_log", "depth": 2,
    })
    require(len(result["direct"]) == 1 and len(result["connected"]) == 3, "Unexpected search counts")
    require("203.0.113.18" not in json.dumps(result), "Masked IP appeared in search response")
    history = request(url + "/search/history")
    report = request(url + "/reports", method="POST", data={"search_id": history[0]["id"]}, status=201)
    pdf = request(f"{url}/reports/{report['id']}/export/pdf", method="POST", raw=True)
    require(pdf.startswith(b"%PDF-"), "Report export did not return a valid PDF header")
    require(request(url + "/audit/verify")["intact"], "Case audit verification failed")
    print("Deployment smoke passed: API, web shell, uploads, 4 artifacts, 3 links, masked search, PDF, intact audit.")
    if workstations:
        check_workstations(request)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5180", help="Workbench test deployment URL")
    parser.add_argument("--workstations", action="store_true", help="Also create two synthetic workstation cases")
    args = parser.parse_args()
    smoke(args.url.rstrip("/"), args.workstations)
