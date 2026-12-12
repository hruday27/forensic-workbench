"""Measure the Workbench with labelled, synthetic evidence in a test database."""

import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from secrets import token_bytes, token_hex, token_urlsafe
from statistics import median
from time import perf_counter_ns
import tracemalloc
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.database import database_url
from app.evidence_crypto import open_evidence, seal_evidence
from app.evidence_parsing import ArtifactType, parse_evidence
from app.graph import case_graph_key
from app.graph_store import graph_connection, graph_driver, graph_paths
from app.main import app


KINDS = (ArtifactType.DOWNLOAD, ArtifactType.FILE, ArtifactType.PROCESS, ArtifactType.NETWORK)
SEED = {"conditions": [{"field": "process_id", "mode": "exact", "value": "4820"}], "evidence_type": "process_log"}
REVEAL = {"show_filenames": True, "show_locations": True, "show_network": True}
VOLUMES = (0, 100, 500)
REPS = 3
QUERY_REPS = 7


def timed(call, *args, **kwargs):
    start = perf_counter_ns()
    result = call(*args, **kwargs)
    return result, (perf_counter_ns() - start) / 1_000_000


def require_status(response, expected):
    if response.status_code != expected:
        raise RuntimeError(f"{response.request.method} {response.request.url.path}: "
                           f"expected HTTP {expected}, got {response.status_code}: {response.text[:350]}")
    return response.json()


def records_for_chain(name, host, pid, ip):
    path = rf"C:\Synthetic\{name}"
    file_hash = sha256(name.encode()).hexdigest()
    identity = {"host": host, "boot_id": "BOOT-1", "process_instance_id": "PROC-1", "process_id": pid}
    return (
        {"timestamp": "2026-12-07T10:13:57Z", "host": host, "file_path": path,
         "url": f"https://downloads.example.com/{name}", "file_instance_id": "FILE-1"},
        {"timestamp": "2026-12-07T10:13:58Z", "host": host, "file_path": path,
         "sha256": file_hash, "file_instance_id": "FILE-1"},
        {"timestamp": "2026-12-07T10:14:03Z", "file_path": path, "sha256": file_hash, **identity},
        {"timestamp": "2026-12-07T10:14:05Z", "ip_address": ip, "port": 443, **identity},
    )


def ref(kind, index):
    return str(kind), f"#/records/{index}"


def fixture(distractor_chains):
    """Write row-order labels independently of the Workbench's correlation code."""
    rows = {kind: [row] for kind, row in zip(
        KINDS, records_for_chain("invoice.exe", "INVOICE-01", 4820, "203.0.113.18"), strict=True
    )}
    download, file, process, network = KINDS
    rows[file].append({**rows[file][0], "file_instance_id": "FILE-OTHER", "sha256": sha256(b"decoy").hexdigest()})
    expected_edges = {
        (ref(download, 0), "saved_as", ref(file, 0)),
        (ref(file, 0), "executed_as", ref(process, 0)),
        (ref(process, 0), "opened_connection", ref(network, 0)),
    }
    for i in range(1, distractor_chains + 1):
        for kind, row in zip(KINDS, records_for_chain(f"background-{i}.exe", f"LAB-{i}", 10_000 + i, "192.0.2.20"),
                             strict=True):
            rows[kind].append(row)
        expected_edges.update((
            (ref(download, i), "saved_as", ref(file, i + 1)),
            (ref(file, i + 1), "executed_as", ref(process, i)),
            (ref(process, i), "opened_connection", ref(network, i)),
        ))
    files = {kind: json.dumps({"records": items}, separators=(",", ":")).encode() for kind, items in rows.items()}
    return files, expected_edges


def account(client):
    credentials = {"email": f"evaluation-{uuid4().hex}@example.com", "password": token_urlsafe(24)}
    require_status(client.post("/api/auth/register", json={**credentials, "display_name": "Evaluation investigator"}), 201)
    login = require_status(client.post("/api/auth/login", json=credentials), 200)
    return {"Authorization": "Bearer " + login["access_token"]}


def create_case(client, owner, files):
    case = require_status(client.post("/api/cases", headers=owner, json={
        "title": "Synthetic evaluation", "description": "Labelled synthetic evidence only", "status": "open",
    }), 201)
    url = f"/api/cases/{case['id']}"
    uploads = {}
    total_upload_ms = 0.0
    record_count = 0
    for kind, body in files.items():
        answer, elapsed = timed(client.post, url + "/evidence", headers={
            **owner, "Content-Type": "application/octet-stream",
            "X-Evidence-Name": f"evaluation-{kind}.json", "X-Evidence-Type": kind,
        }, content=body)
        upload = require_status(answer, 201)
        assert upload["sha256"] == sha256(body).hexdigest()
        uploads[kind] = upload["id"]
        record_count += upload["record_count"]
        total_upload_ms += elapsed
    answer, graph_ms = timed(client.post, url + "/graph", headers=owner)
    graph = require_status(answer, 200)
    assert graph["state"] == "ready" and graph["node_count"] == record_count
    return url, uploads, graph, total_upload_ms, graph_ms


def search(client, owner, url, criteria):
    response, elapsed = timed(client.post, url + "/search", headers=owner, json=criteria)
    result = require_status(response, 200)
    assert not result["direct_limited"] and not result["connected_limited"]
    return result, elapsed


def results(response):
    return {(item["record"]["kind"], item["record"]["source_reference"]): item["record"]
            for item in response["direct"] + response["connected"]}


def scores(expected, returned):
    tp, fp, fn = len(expected & returned), len(returned - expected), len(expected - returned)
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": tp / (tp + fp) if returned else 0.0, "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
    }


def read_edges(key, revision):
    query = """
        MATCH (g:CaseGraph {key: $key, revision: $revision})-[:CONTAINS_ARTIFACT]->(source)
        MATCH (source)-[edge:CORRELATED_WITH]->(target)<-[:CONTAINS_ARTIFACT]-(g)
        RETURN source.kind, source.source_reference, edge.kind, target.kind, target.source_reference
    """
    driver = graph_driver(*graph_connection())
    with driver.session(database="neo4j") as session:
        return {((sk, sr), edge, (tk, tr)) for sk, sr, edge, tk, tr in
                session.run(query, key=key, revision=revision).values()}


def upload_stages(files):
    _, parsing = timed(lambda: [parse_evidence(body, "json", kind) for kind, body in files.items()])
    key, case_id = token_bytes(32), uuid4()
    inputs = [(uuid4(), body) for body in files.values()]
    sealed, encryption = timed(lambda: [seal_evidence(key, case_id, uid, body) for uid, body in inputs])
    opened, decryption = timed(lambda: [open_evidence(key, case_id, uid, data)
                                        for (uid, _), data in zip(inputs, sealed, strict=True)])
    assert opened == list(files.values())
    return parsing, encryption, decryption


def evaluate_case(client, owner, files, expected_edges):
    url, uploads, graph, ingest_ms, graph_ms = create_case(client, owner, files)
    key = case_graph_key(UUID(url.rsplit("/", 1)[-1]))
    observed = read_edges(key, graph["revision"])
    assert len(observed) == graph["edge_count"]
    depth0_times, depth2_times, traversal_times = [], [], []
    for _ in range(QUERY_REPS):
        flat, depth0 = search(client, owner, url, {**SEED, "depth": 0})
        connected, depth2 = search(client, owner, url, {**SEED, "depth": 2})
        assert connected["graph_state"] == "ready"
        seed_id = connected["direct"][0]["record"]["id"]
        (state, paths, limited), traversal = timed(graph_paths, key, graph["revision"], [seed_id], 2, 50)
        assert state == "ready" and not limited
        assert set(paths) == {row["record"]["id"] for row in connected["connected"]}
        depth0_times.append(depth0)
        depth2_times.append(depth2)
        traversal_times.append(traversal)

    filename, _ = search(client, owner, url, {"conditions": [{"field": "filename", "value": "invoice.exe"}]})
    revealed, _ = search(client, owner, url, {**SEED, "depth": 2, "privacy": REVEAL})
    visible, masked = results(revealed), results(connected)
    assert {k: row["id"] for k, row in visible.items()} == {k: row["id"] for k, row in masked.items()}
    fields = 0
    for label, shown in visible.items():
        sensitive = {**shown["preview"], "upload_filename": shown["upload_filename"]}
        protected = {**masked[label]["preview"], "upload_filename": masked[label]["upload_filename"]}
        fields += sum(value is not None and protected[field] is None for field, value in sensitive.items())
        assert all(value is None for value in protected.values())
    assert connected["disclosure"]["revealed"] == []
    assert not any(value in json.dumps(connected) for value in ("invoice.exe", "203.0.113.18", "downloads.example.com"))
    expected = {ref(kind, 0) for kind in KINDS}
    assert connected["disclosure"]["outside_selection"] == graph["node_count"] - len(masked)

    verification = 0.0
    for upload in uploads.values():
        response, elapsed = timed(client.post, f"{url}/evidence/{upload}/integrity", headers=owner)
        assert require_status(response, 201)["status"] == "verified"
        verification += elapsed
    parsing, encryption, decryption = upload_stages(files)
    return {
        "case_url": url, "process_upload": uploads[ArtifactType.PROCESS],
        "records": graph["node_count"], "expected_edges": len(expected_edges),
        "edge_scores": scores(expected_edges, observed),
        "depth0_scores": scores(expected, set(results(flat))),
        "filename_scores": scores(expected, set(results(filename))),
        "depth2_scores": scores(expected, set(masked)),
        "selected": len(masked), "unrelated_returned": len(set(masked) - expected),
        "outside_selection": connected["disclosure"]["outside_selection"],
        "redacted_fields": fields, "inferred_paths": connected["disclosure"]["needs_review"],
        "timing_ms": {
            "upload_all": ingest_ms, "parse_all": parsing, "seal_all": encryption, "open_all": decryption,
            "build_graph": graph_ms, "verify_all": verification,
            "depth0": depth0_times, "depth2": depth2_times, "traversal": traversal_times,
        },
    }


def peak_allocations(client, owner, files):
    tracemalloc.start()
    try:
        url, _, _, _, _ = create_case(client, owner, files)
        search(client, owner, url, {**SEED, "depth": 2})
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def check_denials(client, owner, outsider, url, upload):
    checks = {
        "anonymous_search": (client.post(url + "/search", json=SEED), 401),
        "nonmember_search": (client.post(url + "/search", headers=outsider, json=SEED), 404),
        "nonmember_graph": (client.get(url + "/graph", headers=outsider), 404),
        "nonmember_original": (client.post(f"{url}/evidence/{upload}/original", headers=outsider), 404),
        "restricted_original": (client.post(f"{url}/evidence/{upload}/original", headers=owner), 403),
    }
    for response, expected in checks.values():
        require_status(response, expected)
    return {name: {"expected": expected, "actual": response.status_code}
            for name, (response, expected) in checks.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    url = os.environ.get("FORENSICS_TEST_DATABASE_URL")
    if not url:
        parser.error("Set FORENSICS_TEST_DATABASE_URL to an isolated test database.")
    os.environ["FORENSICS_DATABASE_URL"] = url
    if not (database_url().database or "").startswith("forensic_test_"):
        parser.error("The evaluation database name must start with forensic_test_.")
    os.environ.setdefault("FORENSICS_JWT_SECRET", token_urlsafe(48))
    os.environ.setdefault("FORENSICS_AUDIT_SECRET", "forensic-test-only-audit-secret-v1-000000")
    os.environ.setdefault("FORENSICS_EVIDENCE_KEY", token_hex(32))
    command.upgrade(Config(str(Path(__file__).with_name("alembic.ini"))), "head")

    runs_by_volume = {size: [] for size in VOLUMES}
    fixtures = {size: fixture(size) for size in VOLUMES}
    with TestClient(app) as client:
        owner, outsider = account(client), account(client)
        warm_files, _ = fixtures[0]
        warm_url, _, _, _, _ = create_case(client, owner, warm_files)
        search(client, owner, warm_url, {**SEED, "depth": 0})
        search(client, owner, warm_url, {**SEED, "depth": 2})
        for run in range(REPS):
            for size, (files, expected_edges) in fixtures.items():
                result = evaluate_case(client, owner, files, expected_edges)
                runs_by_volume[size].append(result)
                print(f"Trial {run + 1}/{REPS}, {result['records']} records, {result['expected_edges']} labelled links",
                      flush=True)
        first = runs_by_volume[0][0]
        denials = check_denials(client, owner, outsider, first["case_url"], first["process_upload"])
        volumes = []
        for size, (files, _) in fixtures.items():
            runs = runs_by_volume[size]
            for result in runs:
                del result["case_url"], result["process_upload"]
            combined = {field: [] for field in runs[0]["timing_ms"]}
            for result in runs:
                for field, value in result["timing_ms"].items():
                    combined[field].extend(value if isinstance(value, list) else [value])
            volumes.append({
                "records": runs[0]["records"], "json_bytes": sum(map(len, files.values())),
                "median_ms": {name: round(median(values), 3) for name, values in combined.items()},
                "python_peak_traced_bytes": peak_allocations(client, owner, files),
                "trials": runs,
            })
    summary = {
        "timestamp": datetime.now(UTC).isoformat(), "platform": platform.platform(),
        "processor": platform.processor(), "python": platform.python_version(),
        "independent_trials": REPS, "query_repetitions_per_trial": QUERY_REPS,
        "authorization": denials, "volumes": volumes,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Evaluation results written to {args.output}")


if __name__ == "__main__":
    main()
