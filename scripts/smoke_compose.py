"""Exercise a running Workbench deployment with a synthetic account and case."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from secrets import token_urlsafe
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4


SAMPLES = Path(__file__).resolve().parents[1] / "samples"
INVOICE = {
    "download": "invoice-downloads.csv",
    "file_metadata": "invoice-file-metadata.json",
    "process_log": "invoice-process.csv",
    "network_log": "invoice-network.log",
}


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def smoke(origin):
    auth = {}

    def request(path, *, method="GET", data=None, headers=None, status=200, raw=False):
        outgoing = {**auth, **(headers or {})}
        if isinstance(data, dict):
            data = json.dumps(data).encode()
            outgoing["Content-Type"] = "application/json"
        try:
            with urlopen(Request(origin + path, method=method, data=data, headers=outgoing), timeout=45) as response:
                observed, body = response.status, response.read()
        except HTTPError as error:
            observed, body = error.code, error.read()
        require(observed == status, f"{method} {path} returned HTTP {observed}, expected {status}")
        return body if raw else json.loads(body)

    health = request("/api/health")
    require(health == {"status": "ok", "service": "forensic-workbench"}, "Unexpected API health response")
    dashboard = request("/dashboard", raw=True)
    require(b'<div id="root"></div>' in dashboard, "Dashboard did not return the React page")
    require(request("/samples/invoice-process.csv", raw=True).splitlines()
            == (SAMPLES / "invoice-process.csv").read_bytes().splitlines(), "Static sample differs from source")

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5180", help="Workbench test deployment URL")
    smoke(parser.parse_args().url.rstrip("/"))
