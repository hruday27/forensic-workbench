from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ntpath
import posixpath
from typing import Literal
from uuid import UUID


RULE_VERSION = "5"
RelationshipKind = Literal[
    "saved_as", "executed_as", "opened_connection", "referred_download",
    "started_process", "recorded_event", "created_file",
]
FIELDS = (
    "timestamp", "host", "filename", "file_path", "sha256", "file_instance_id",
    "parent_process_id", "parent_process_instance_id", "process_start", "parent_start", "protocol", "level",
    "event_id", "event_record_id", "provider", "process_id", "process_instance_id", "boot_id", "ip_address", "port",
    "channel", "logon_type", "source_ip", "target_account", "target_domain", "actor_account", "actor_domain",
    "group_sid", "group_name", "member_sid",
)


@dataclass(frozen=True)
class Artifact:
    id: str
    upload_id: str
    kind: str
    source_reference: str
    attributes: dict[str, str | int]


@dataclass(frozen=True)
class Link:
    source: str
    target: str
    kind: RelationshipKind
    confidence: str
    rule: str
    explanation: str
    support: dict[str, str | int]

    @property
    def id(self) -> str:
        return f"{self.source}/{self.kind}/{self.target}"


def text(artifact: Artifact, field: str) -> str:
    value = artifact.attributes.get(field)
    return value if isinstance(value, str) else ""


def host(artifact: Artifact) -> str:
    value = text(artifact, "host").strip().casefold()
    return "" if value in {"-", "unknown", "n/a", "null"} else value


def normalized_path(artifact: Artifact) -> str:
    value = text(artifact, "file_path")
    if not value:
        return ""
    if ntpath.splitdrive(value)[0] or "\\" in value:
        return ntpath.normcase(ntpath.normpath(value))
    return posixpath.normpath(value)


def file_key(artifact: Artifact) -> tuple[str, ...]:
    instance = text(artifact, "file_instance_id")
    return host(artifact), "" if instance.casefold() in {"-", "0", "unknown", "null", "n/a"} else instance


def executable_key(artifact: Artifact) -> tuple[str, ...]:
    return host(artifact), normalized_path(artifact), text(artifact, "sha256").lower()


def process_key(item: Artifact, parent: bool = False) -> tuple[str, ...]:
    instance = text(item, "parent_process_instance_id" if parent else "process_instance_id")
    if instance.lower() in {"", "-", "0", "unknown", "n/a", "null"}:
        return ()
    try:
        guid = UUID(instance)
    except ValueError:
        # Short instance IDs are scoped to a single boot.
        boot = text(item, "boot_id")
        return (host(item), boot, instance) if boot else ()
    return (host(item), str(guid)) if guid.int else ()


def snapshot_key(item: Artifact, parent: bool = False) -> tuple[str, ...]:
    pid = item.attributes.get("parent_process_id" if parent else "process_id")
    field = "parent_start" if parent else "process_start"
    start = text(item, "timestamp" if item.kind == "process_log" and not parent else field)
    return (host(item), text(item, "boot_id"), str(pid), start) if pid and start else ()


def timestamp(artifact: Artifact) -> datetime | None:
    value = text(artifact, "timestamp")
    if not value:
        return None
    try:
        date = datetime.fromisoformat(value)
    except ValueError:
        return None
    return date if date.tzinfo is not None else None


def ordered_times(
    first: Artifact, later: Artifact, first_field: str, later_field: str,
) -> dict[str, str] | None:
    start, end = timestamp(first), timestamp(later)
    if start is not None and end is not None and end < start:
        return None
    return {
        field: date.isoformat()
        for field, date in ((first_field, start), (later_field, end))
        if date is not None
    }


def candidate(index, key: tuple[str, ...]) -> Artifact | None:
    candidates = index.get(key, ())
    return candidates[0] if len(candidates) == 1 else None


def within(first: Artifact, later: Artifact, window: timedelta) -> bool:
    start, end = timestamp(first), timestamp(later)
    return start is not None and end is not None and timedelta(0) <= end - start <= window


def process_link(item: Artifact, processes, snapshots) -> Link | None:
    parent = item.kind == "process_log"
    if parent:
        kind, time_field = "started_process", "child_time"
    elif item.kind == "network_log":
        kind, time_field = "opened_connection", "connection_time"
    elif item.kind == "system_log":
        kind, time_field = "recorded_event", "event_time"
    elif item.kind == "file_metadata" and text(item, "event_id") == "11" and (
        text(item, "provider").casefold() == "microsoft-windows-sysmon"
    ):
        kind, time_field = "created_file", "file_time"
    else:
        return None

    identity = text(item, "parent_process_instance_id" if parent else "process_instance_id")
    pid = item.attributes.get("parent_process_id" if parent else "process_id")
    boot = text(item, "boot_id")
    if identity:
        key = process_key(item, parent)
        process = candidate(processes, key)
        if process is None:
            return None
        source_boot = text(process, "boot_id")
        if boot and source_boot and boot != source_boot:
            return None
        if pid is not None and process.attributes.get("process_id", pid) != pid:
            return None
        confidence = "source_linked"
        rule = "process_network_instance" if item.kind == "network_log" else kind + "_instance"
        support = {"host": host(item), "process_instance_id": identity}
        if boot and source_boot:
            support["boot_id"] = boot
        explanation = "The same computer and process instance are recorded in both exports."
        if parent:
            explanation = "The child names this process instance as its parent on the same computer."
    elif parent or item.kind == "network_log":
        process = candidate(snapshots, snapshot_key(item, parent))
        if process is None or timestamp(item) is None:
            return None
        confidence = "inferred"
        rule = kind + "_snapshot"
        support = {"host": host(item), "boot_id": boot, "process_id": pid}
        explanation = "The computer, boot, process ID and recorded process start time match the snapshot."
    else:
        return None
    if process.id == item.id:
        return None
    times = ordered_times(process, item, "parent_time" if parent else "process_time", time_field)
    if times is None:
        return None
    return Link(process.id, item.id, kind, confidence, rule, explanation, {**support, **times})


def related(artifacts: list[Artifact]) -> list[Link]:
    files = defaultdict(list)
    executables = defaultdict(list)
    processes = defaultdict(list)
    snapshots = defaultdict(list)
    visits = defaultdict(list)
    for item in artifacts:
        if not host(item):
            continue
        if item.kind == "file_metadata":
            if all(key := file_key(item)):
                files[key].append(item)
            if all(key := executable_key(item)):
                executables[key].append(item)
        elif item.kind == "process_log":
            if key := process_key(item):
                processes[key].append(item)
            if (key := snapshot_key(item)) and all(key):
                snapshots[key].append(item)
        elif item.kind == "browser_history" and (url := text(item, "url")):
            visits[host(item), url].append(item)

    links = []
    for item in artifacts:
        if not host(item):
            continue
        if link := process_link(item, processes, snapshots):
            links.append(link)
        if item.kind == "download":
            referrer = text(item, "referrer")
            visit = candidate(visits, (host(item), referrer))
            if visit and referrer.startswith(("https://", "http://")) and within(visit, item, timedelta(minutes=30)):
                links.append(Link(
                    visit.id, item.id, "referred_download", "inferred", "visit_referrer",
                    "The download referrer matches a unique page visited on this computer in the preceding 30 minutes.",
                    {"host": host(item), "matching_field": "Visit URL and download referrer", "visit_time": text(visit, "timestamp"),
                     "download_time": text(item, "timestamp")},
                ))
            key = file_key(item)
            file = candidate(files, key)
            if file:
                digest = text(item, "sha256")
                if digest and text(file, "sha256") and digest != text(file, "sha256"):
                    continue
                times = ordered_times(item, file, "download_time", "file_time")
                if times is not None:
                    links.append(Link(
                        item.id, file.id, "saved_as", "source_linked", "download_file_instance",
                        "The download and file record share a file-instance ID on the same host.",
                        {"host": key[0], "file_instance_id": key[1], **times},
                    ))
            elif key not in files:
                path_key = executable_key(item)
                file = candidate(executables, path_key)
                if file and not (key[1] and text(file, "file_instance_id")) and within(item, file, timedelta(minutes=10)):
                    links.append(Link(
                        item.id, file.id, "saved_as", "inferred", "download_path_hash",
                        "The computer, path and SHA-256 match a unique file recorded within 10 minutes of download.",
                        {"host": path_key[0], "file_path": path_key[1], "sha256": path_key[2],
                         "download_time": text(item, "timestamp"), "file_time": text(file, "timestamp")},
                    ))
        elif item.kind == "process_log":
            key = executable_key(item)
            file = candidate(executables, key)
            if file and within(file, item, timedelta(hours=24)):
                links.append(Link(
                    file.id, item.id, "executed_as", "inferred", "file_process_path_hash",
                    "The host, executable path, and SHA-256 match, and the process follows the file event within 24 hours.",
                    {"host": key[0], "file_path": key[1], "sha256": key[2],
                     "file_time": text(file, "timestamp"), "process_time": text(item, "timestamp")},
                ))
    return links


def node_title(artifact: Artifact) -> str:
    attributes = artifact.attributes
    if artifact.kind == "browser_history" and (url := text(artifact, "url")):
        domain = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        return domain.rsplit("@", 1)[-1][:120] or artifact.source_reference
    if artifact.kind == "system_log" and (event := text(artifact, "event_id")):
        return f"Event {event} {text(artifact, 'provider')}".strip()[:120]
    if artifact.kind == "network_log" and (address := attributes.get("ip_address")):
        destination = f"[{address}]" if ":" in str(address) else str(address)
        return f"{destination}:{attributes['port']}" if "port" in attributes else str(address)
    return str(
        attributes.get("filename") or
        (f"PID {attributes['process_id']}" if "process_id" in attributes else "") or
        attributes.get("host") or
        artifact.source_reference
    )[:120]
