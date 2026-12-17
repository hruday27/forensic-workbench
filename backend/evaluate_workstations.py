"""Exercise the seven relationship types against scenario labels in an isolated database."""
import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
from secrets import token_hex, token_urlsafe
from statistics import median
from uuid import UUID

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.database import database_url
from app.evidence_parsing import ArtifactType
from app.graph import case_graph_key
from app.main import app
from evaluate import account, create_case, read_edges, ref, REVEAL, results, scores, search

VISIT, DOWNLOAD, FILE, PROCESS, NETWORK, SYSTEM = ArtifactType
TRIALS = 7


def workload(size):
    rows = {kind: [] for kind in ArtifactType}
    edges = set()
    target = set()

    for index in range(size):
        variant = index % 10
        computer = f"BENCH-{index:05d}"
        common = {"computer": computer, "boot_id": "boot-a"}
        # Labels describe the simulated events. Missing and incorrect identifiers change
        # the observations only, never the ground truth.
        def add(kind, second, **fields):
            label = ref(kind, len(rows[kind]))
            rows[kind].append({**common, "timestamp": f"2026-12-10T06:01:{second:02d}Z", **fields})
            return label

        page = "https://portal.example.org/files"
        filename = "Document.pdf.exe" if index % 2 == 0 else "MeetingSetup.exe"
        image = {"file_path": "C:\\Downloads\\" + filename, "sha256": sha256(computer.encode()).hexdigest()}
        parent = {"process_id": 20000 + index, "process_instance_id": "A"}
        child = {"process_id": 30000 + index, "process_instance_id": "B"}
        visit = add(VISIT, 1, url=page)
        download = add(DOWNLOAD, 4, referrer=page, url=page + "/package", file_id="one", **image)
        file = add(FILE, 6, file_id="one", **image)
        process = add(PROCESS, 9, **parent, **image)
        helper = add(PROCESS, 11, parent_process_instance_id="A", parent_process_id=parent["process_id"],
                     file_path=r"C:\Windows\powershell.exe" if index % 2 == 0 else r"C:\Tools\Meeting.exe", **child)
        network = add(NETWORK, 16, remote_ip="203.0.113.201", remote_port=8443, process_id=child["process_id"],
                      process_instance_id="" if variant == 1 else "B")
        event = add(SYSTEM, 15, event_id=22, message="Private fixture message", **child)
        created = add(FILE, 17, file_path=r"C:\Temp\Cache.bin", event_id=11, provider="Microsoft-Windows-Sysmon", **child)
        edges.update({
            (visit, "referred_download", download), (download, "saved_as", file), (file, "executed_as", process),
            (process, "started_process", helper), (helper, "opened_connection", network),
            (helper, "recorded_event", event), (helper, "created_file", created),
        })
        if index == 0:
            target = {visit, download, file, process, helper, network, event, created}
        # Unrelated observations include duplicate content, repeat visits and one
        # deliberately misattributed connection in every ten scenarios.
        add(FILE, 7, file_id="different", file_path=image["file_path"],
            sha256=image["sha256"] if variant == 2 else "c" * 64)
        add(VISIT, 0, url=page if variant == 3 else "https://mail.example.org")
        add(NETWORK, 29, process_id=child["process_id"], remote_ip="192.0.2.44", remote_port=443,
            process_instance_id="B" if variant == 4 else "C")
        add(SYSTEM, 42, event_id=12, message="Unrelated observation")
    files = {k: json.dumps({"records": v}).encode() for k, v in rows.items()}
    return files, edges, target


def measure(client, headers, size):
    files, expected, target = workload(size)
    url, _, graph, upload_ms, build_ms = create_case(client, headers, files)
    observed = read_edges(case_graph_key(UUID(url.split("/")[-1])), graph["revision"])
    timings = {}
    selection = {}
    query = {"conditions": [{"field": "process_id", "value": "20000"}], "evidence_type": "process_log"}
    for depth in (0, 3):
        times = []
        for _ in range(TRIALS):
            output, latency = search(client, headers, url, {**query, "depth": depth})
            times.append(round(latency, 3))
        timings[str(depth)] = {"median_ms": median(times), "runs_ms": times}
        selection[str(depth)] = scores(target, set(results(output)))
    revealed, _ = search(client, headers, url, {**query, "depth": 3, "privacy": REVEAL})
    masked = results(output)
    exposed = results(revealed)
    assert set(masked) == set(exposed)
    def count_values(records):
        return sum(int(row["upload_filename"] is not None) + sum(
            value is not None for key, value in row["preview"].items() if key in {"file_path", "url", "ip_address", "port"}
        ) for row in records.values())
    assert count_values(masked) == 0
    markers = ["Document.pdf.exe", "203.0.113.201", "BENCH-", "portal.example.org", "evaluation-process_log.json"]
    assert not any(token in json.dumps([graph, output]) for token in markers)
    return {
        "records": graph["node_count"], "labelled_edges": len(expected), "observed_edges": len(observed),
        "edges": scores(expected, observed),
        "per_relationship": {
            kind: scores({e for e in expected if e[1] == kind}, {e for e in observed if e[1] == kind})
            for kind in sorted({e[1] for e in expected})
        },
        "flagged_records": graph["flagged_count"], "selection": selection,
        "protected_values": {"masked": count_values(masked), "revealed": count_values(exposed)},
        "upload_ms": round(upload_ms, 3), "build_ms": round(build_ms, 3), "search": timings,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.environ["FORENSICS_DATABASE_URL"] = os.environ["FORENSICS_TEST_DATABASE_URL"]
    if not database_url().database.startswith("forensic_test_"):
        parser.error("Use an isolated forensic_test_ database.")
    os.environ.setdefault("FORENSICS_JWT_SECRET", token_urlsafe(48))
    os.environ.setdefault("FORENSICS_AUDIT_SECRET", token_urlsafe(48))
    os.environ.setdefault("FORENSICS_EVIDENCE_KEY", token_hex(32))
    command.upgrade(Config(str(Path(__file__).with_name("alembic.ini"))), "head")
    with TestClient(app) as client:
        headers = account(client)
        measure(client, headers, 10)
        runs = [measure(client, headers, size) for size in (10, 100, 500)]
    data = {"utc": datetime.now(UTC).isoformat(), "testclient_search_repetitions": TRIALS, "volumes": runs}
    args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    for run in runs:
        print(run["records"], run["edges"], run["search"]["3"]["median_ms"])


if __name__ == "__main__":
    main()
