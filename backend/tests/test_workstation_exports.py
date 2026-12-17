from dataclasses import replace

from app.evidence_parsing import ArtifactType, parse_evidence
from app.graph_rules import Artifact, related
from app.review import CHILD_SHELL, DOCUMENT_NAME, SHELL_NETWORK, review_notes


HOST = "WS-21"
START = "2026-12-10T08:00:00+00:00"
LATER = "2026-12-10T08:00:05+00:00"
GUID = "{57479e13-a5f4-453f-abbc-02696580f518}"


def record(kind, identity, **fields):
    return Artifact(identity, "upload", kind, "line 2", {"host": HOST, "timestamp": START, **fields})


def test_sysmon_sources_and_powershell_csv():
    content = (
        "#TYPE System.Management.Automation.PSCustomObject\r\n"
        "Computer;ProcessGuid;ProcessId;UtcTime;Image;Hashes\r\n"
        f"{HOST};{GUID};1476;2026-12-10 08:00:00.000;C:\\Apps\\Client.exe;SHA1=aa,SHA256={'B'*64}\r\n"
    )
    [row] = parse_evidence(content.encode("utf-16"), "csv", ArtifactType.PROCESS)
    assert row.source_reference == "line 3"
    assert not row.warnings
    assert row.attributes["sha256"] == "b" * 64
    assert row.attributes["timestamp"] == START
    process = Artifact("source", "u", "process_log", row.source_reference, row.attributes)
    [file] = parse_evidence(
        f"Computer\tProcessGuid\tProviderName\tEventID\tImage\tTargetFilename\n"
        f"{HOST}\t{GUID.upper()}\tMicrosoft-Windows-Sysmon\t11\tClient.exe\tC:\\Docs\\Note.txt".encode(),
        "tsv", ArtifactType.FILE,
    )
    assert file.attributes["filename"] == "Note.txt"
    created = Artifact("created", "f", "file_metadata", file.source_reference, file.attributes)
    child = record("process_log", "child", parent_process_instance_id=GUID, parent_process_id=1476)
    event = record("system_log", "event", process_instance_id=GUID, event_id="22")
    connection = record("network_log", "socket", process_instance_id=GUID, process_id=1476)
    assert {link.kind for link in related([process, child, event, connection, created])} == {
        "started_process", "recorded_event", "opened_connection", "created_file",
    }
    assert not related([process, replace(process, id="duplicate"), connection])
    for change in ({"host": "WS-99"}, {"process_id": 19}, {"timestamp": "2026-12-09T07:00:00Z"}):
        assert not related([process, replace(connection, attributes=connection.attributes | change)])


def test_snapshot_requires_start_time_host_and_boot():
    process = record("process_log", "source", boot_id="B", process_id=15)
    socket = record("network_log", "socket", boot_id="B", process_id=15, process_start=START, timestamp=LATER)
    child = record("process_log", "child", boot_id="B", parent_process_id=15, parent_start=START, timestamp=LATER)
    links = related([process, socket, child])
    assert {link.kind for link in links} == {"opened_connection", "started_process"}
    assert all(link.confidence == "inferred" for link in links)
    for change in ({"boot_id": ""}, {"boot_id": "C"}, {"process_start": LATER}, {"process_start": ""},
                   {"process_instance_id": GUID}, {"host": "WS-99"}):
        assert not related([process, replace(socket, attributes=socket.attributes | change)])


def test_visit_and_download_time_limits_and_ambiguity():
    url = "https://portal.example.org/reports"
    visit = record("browser_history", "visit", url=url)
    path = {"file_path": r"C:\Downloads\report.pdf", "sha256": "a" * 64}
    download = record("download", "download", referrer=url, **path)
    saved = record("file_metadata", "file", timestamp=LATER, **path)
    assert {link.rule for link in related([visit, download, saved])} == {"visit_referrer", "download_path_hash"}
    assert not related([visit, replace(visit, id="second"), download])
    assert not related([download, saved, replace(saved, id="copy")])
    assert not related([visit, replace(download, attributes=download.attributes | {"timestamp": "2026-12-10T08:30:01Z"})])
    assert not related([download, replace(saved, attributes=saved.attributes | {"timestamp": "2026-12-10T08:10:01Z"})])
    indexed = replace(download, attributes=download.attributes | {"file_instance_id": "F1"})
    for change in ({"file_instance_id": "F2"}, {"file_instance_id": "F1", "sha256": "b" * 64}):
        assert not related([indexed, replace(saved, attributes=saved.attributes | change)])


def test_review_cues_require_connected_records_and_valid_times():
    shared = {"file_path": r"C:\Downloads\report.pdf.exe", "sha256": "e" * 64}
    source = record("download", "download", filename="Report.PDF.EXE", file_instance_id="F")
    file = record("file_metadata", "file", file_instance_id="F", **shared)
    parent = record("process_log", "parent", process_instance_id=GUID, **shared)
    shell = record("process_log", "child", parent_process_instance_id=GUID, filename="pwsh.exe",
                   timestamp=LATER, process_instance_id="S", boot_id="boot-2")
    socket = record("network_log", "socket", process_instance_id="S", boot_id="boot-2", timestamp=LATER)
    chain = [source, file, parent, shell, socket]
    assert review_notes(chain, related(chain)) == {"download": [DOCUMENT_NAME], "child": [CHILD_SHELL, SHELL_NETWORK]}
    assert not review_notes(chain[1:], related(chain[1:]))
    late = replace(socket, attributes=socket.attributes | {"timestamp": "2026-12-10T08:05:06Z"})
    delayed = [*chain[:-1], late]
    assert review_notes(delayed, related(delayed))["child"] == [CHILD_SHELL]
    assert not review_notes([record("download", "plain", filename="Q4.report.pdf")], [])
