from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ntpath
import posixpath


RULE_VERSION = "2"
FIELDS = (
    "timestamp", "host", "filename", "file_path", "sha256", "file_instance_id",
    "process_id", "process_instance_id", "boot_id", "ip_address", "port",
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
    kind: str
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
    return text(artifact, "host").casefold()


def normalized_path(artifact: Artifact) -> str:
    value = text(artifact, "file_path")
    if not value:
        return ""
    if ntpath.splitdrive(value)[0] or "\\" in value:
        return ntpath.normcase(ntpath.normpath(value))
    return posixpath.normpath(value)


def file_key(artifact: Artifact) -> tuple[str, ...]:
    return host(artifact), text(artifact, "file_instance_id")


def executable_key(artifact: Artifact) -> tuple[str, ...]:
    return host(artifact), normalized_path(artifact), text(artifact, "sha256").lower()


def process_key(artifact: Artifact) -> tuple[str, ...]:
    return host(artifact), text(artifact, "boot_id"), text(artifact, "process_instance_id")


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


def related(artifacts: list[Artifact]) -> list[Link]:
    files = defaultdict(list)
    executables = defaultdict(list)
    processes = defaultdict(list)
    for item in artifacts:
        if item.kind == "file_metadata":
            if all(key := file_key(item)):
                files[key].append(item)
            if all(key := executable_key(item)):
                executables[key].append(item)
        elif item.kind == "process_log" and all(key := process_key(item)):
            processes[key].append(item)

    links = []
    for item in artifacts:
        if item.kind == "download":
            key = file_key(item)
            file = candidate(files, key)
            if file is None:
                continue
            times = ordered_times(item, file, "download_time", "file_time")
            if times is not None:
                links.append(Link(
                    item.id, file.id, "saved_as", "source_linked", "download_file_instance",
                    "The download and file record share a file-instance ID on the same host.",
                    {"host": key[0], "file_instance_id": key[1], **times},
                ))
        elif item.kind == "process_log":
            key = executable_key(item)
            if (file := candidate(executables, key)) is not None:
                start, end = timestamp(file), timestamp(item)
                if start is not None and end is not None and timedelta(0) <= end - start <= timedelta(hours=24):
                    links.append(Link(
                        file.id, item.id, "executed_as", "inferred", "file_process_path_hash",
                        "The host, executable path, and SHA-256 match, and the process follows the file event within 24 hours.",
                        {"host": key[0], "file_path": key[1], "sha256": key[2],
                         "file_time": start.isoformat(), "process_time": end.isoformat()},
                    ))
        elif item.kind == "network_log":
            key = process_key(item)
            process = candidate(processes, key)
            if process is None:
                continue
            times = ordered_times(process, item, "process_time", "connection_time")
            if times is not None:
                links.append(Link(
                    process.id, item.id, "opened_connection", "source_linked", "process_network_instance",
                    "The network and process records share a process-instance ID, host, and boot ID.",
                    {"host": key[0], "boot_id": key[1], "process_instance_id": key[2], **times},
                ))
    return links


def node_title(artifact: Artifact) -> str:
    attributes = artifact.attributes
    if artifact.kind == "network_log" and (address := attributes.get("ip_address")):
        return f"{address}:{attributes['port']}" if "port" in attributes else str(address)
    return str(
        attributes.get("filename") or
        (f"PID {attributes['process_id']}" if "process_id" in attributes else "") or
        attributes.get("host") or
        artifact.source_reference
    )[:120]
