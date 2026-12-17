import csv
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from io import StringIO
from ipaddress import ip_address
import json
from pathlib import PureWindowsPath
import re
from typing import Any


MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_RECORDS = 10_000
MAX_FIELD_LENGTH = 2048
SUPPORTED_SUFFIXES = {"csv", "tsv", "json", "jsonl", "ndjson", "txt", "log"}


class ArtifactType(StrEnum):
    BROWSER = "browser_history"
    DOWNLOAD = "download"
    FILE = "file_metadata"
    PROCESS = "process_log"
    NETWORK = "network_log"
    SYSTEM = "system_log"


class EvidenceFormatError(ValueError):
    pass


@dataclass(frozen=True)
class ParsedRecord:
    source_reference: str
    attributes: dict[str, str | int]
    warnings: list[str]


ALIASES = {
    "timestamp": ("timestamp", "time", "utc_time", "utctime", "event_time", "visit_time", "time_created", "timecreated"),
    "host": ("host", "hostname", "computer", "device_name", "computername", "machinename", "pscomputername"),
    "filename": ("filename", "file_name", "target_name"),
    "file_path": ("file_path", "path", "filepath", "target_path", "image", "executable_path", "executablepath", "fullname", "targetfilename"),
    "sha256": ("sha256", "sha_256", "file_hash", "hash"),
    "process_id": ("process_id", "pid", "processid"),
    "parent_process_id": ("parent_process_id", "parent_pid", "ppid", "parentprocessid"),
    "process_instance_id": ("process_instance_id", "process_guid", "processguid"),
    "parent_process_instance_id": ("parent_process_instance_id", "parent_process_guid", "parentprocessguid"),
    "process_start": ("process_start", "processstarttime"),
    "parent_start": ("parent_start", "parentstarttime"),
    "file_instance_id": ("file_instance_id", "file_id"),
    "boot_id": ("boot_id", "boot_identifier", "bootid"),
    "url": ("url", "download_url", "target_url", "visited_url"),
    "referrer": ("referrer", "referrer_url", "referer", "tab_url"),
    "ip_address": ("ip_address", "destination_ip", "remote_ip", "dst_ip", "ip", "destinationip", "remoteaddress"),
    "port": ("port", "destination_port", "remote_port", "dst_port", "destinationport", "remoteport"),
    "event_id": ("event_id", "eventid"),
    "provider": ("provider", "providername"),
    "level": ("level", "leveldisplayname"),
    "protocol": ("protocol",),
    "state": ("state",),
    "event_record_id": ("recordid", "eventrecordid", "event_record_id"),
    "visit_id": ("visit_id",),
    "download_id": ("download_id",),
    "size_bytes": ("size_bytes", "sizebytes"),
    "modified_utc": ("modified_utc", "modifiedutc"),
    "observed_utc": ("observed_utc", "observedutc"),
    "message": ("message", "event_message"),
}

SECURITY_ALIASES = {
    "channel": ("channel", "log_name", "logname"),
    "source_ip": ("source_ip", "sourceip", "ipaddress"),
    "logon_type": ("logon_type", "logontype"),
    "target_account": ("target_account", "targetusername"),
    "target_domain": ("target_domain", "targetdomainname"),
    "actor_account": ("actor_account", "subjectusername"),
    "actor_domain": ("actor_domain", "subjectdomainname"),
    "group_sid": ("group_sid", "groupsid"),
    "group_name": ("group_name", "groupname"),
    "member_sid": ("member_sid", "membersid"),
}


def canonical_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")


def decode_text(content: bytes) -> str:
    try:
        encoding = "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        text = content.decode(encoding)
    except UnicodeDecodeError:
        raise EvidenceFormatError("Use a UTF-8 or BOM-marked UTF-16 export.") from None
    if "\x00" in text or not text.strip():
        raise EvidenceFormatError("The file is empty or contains binary data.")
    return text


def unique_json_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceFormatError("The JSON export contains duplicate object fields.")
        result[key] = value
    return result


def invalid_json_constant(_value: str) -> None:
    raise EvidenceFormatError("The JSON export contains a non-finite number.")


def load_json(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=unique_json_fields, parse_constant=invalid_json_constant)
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, EvidenceFormatError):
            raise
        raise EvidenceFormatError("The JSON export contains invalid syntax or values.") from None


def source_rows(text: str, suffix: str, artifact: ArtifactType):
    if suffix in ("csv", "tsv"):
        stream = StringIO(text, newline="")
        # Windows PowerShell Export-Csv may emit a type line before its header.
        offset = int(text.startswith("#TYPE "))
        if offset:
            stream.readline()
        delimiter = "\t" if suffix == "tsv" else ","
        if suffix == "csv":
            header = stream.readline()
            stream.seek(0)
            if offset:
                stream.readline()
            if ";" in header and "," not in header:
                delimiter = ";"
            elif "\t" in header and "," not in header:
                delimiter = "\t"
        reader = csv.reader(stream, delimiter=delimiter, strict=True)
        try:
            raw_columns = next(reader, [])
            columns = [canonical_key(column) for column in raw_columns]
            if not columns or "" in columns or len(set(columns)) != len(columns):
                raise EvidenceFormatError("CSV needs a header with distinct, nonempty column names.")
            while True:
                line = reader.line_num + 1 + offset
                row = next(reader, None)
                if row is None:
                    return
                if not row or all(not cell.strip() for cell in row):
                    continue
                if len(row) != len(columns):
                    raise EvidenceFormatError(f"CSV row starting on line {line} has the wrong number of columns.")
                yield f"line {line}", dict(zip(columns, row, strict=True))
        except csv.Error:
            raise EvidenceFormatError("The CSV export contains invalid quoting or oversized fields.") from None

    elif suffix == "json":
        document = load_json(text)
        if isinstance(document, dict) and "records" in document:
            records = document["records"]
            pointer = "/records"
        elif isinstance(document, list):
            records = document
            pointer = ""
        elif isinstance(document, dict):
            yield "#", document
            return
        else:
            raise EvidenceFormatError("JSON evidence must contain an object or an array of records.")
        if not isinstance(records, list):
            raise EvidenceFormatError("The JSON records field must contain an array.")
        for index, row in enumerate(records):
            yield f"#{pointer}/{index}", row

    else:
        for line, raw in enumerate(StringIO(text), 1):
            value = raw.strip()
            if not value:
                continue
            if value.startswith("{"):
                try:
                    row = load_json(value)
                except EvidenceFormatError as exc:
                    raise EvidenceFormatError(f"Line {line}: {exc}") from None
            elif artifact == ArtifactType.SYSTEM and suffix in ("log", "txt"):
                row = {"message": value}
            else:
                raise EvidenceFormatError(f"Line {line} must contain one JSON object for this artifact type.")
            yield f"line {line}", row


def timestamp(value: str | int | float) -> str:
    if isinstance(value, (int, float)) or re.fullmatch(r"[+-]?\d+(?:\.\d+)?", value):
        seconds = float(value)
        date = datetime.fromtimestamp(seconds / 1000 if abs(seconds) >= 100_000_000_000 else seconds, UTC)
    else:
        date = datetime.fromisoformat(value)
        if date.tzinfo is None:
            raise ValueError("Timestamp has no time zone.")
    return date.astimezone(UTC).isoformat()


def normalize_value(field: str, raw: Any) -> str | int:
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        raise ValueError
    value = raw.strip() if isinstance(raw, str) else raw
    if field in ("timestamp", "process_start", "parent_start", "modified_utc", "observed_utc"):
        return timestamp(value)
    if field in ("event_id", "event_record_id", "visit_id", "download_id", "size_bytes", "logon_type") and isinstance(value, int):
        return str(value)
    if field in ("process_id", "parent_process_id", "port"):
        if isinstance(value, float):
            raise ValueError
        number = int(value, 16) if isinstance(value, str) and value.lower().startswith("0x") else int(value)
        if not 0 <= number <= (65535 if field == "port" else 4294967295):
            raise ValueError
        return number
    if not isinstance(value, str) or "\x00" in value or len(value) > MAX_FIELD_LENGTH:
        raise ValueError
    if field == "ip_address":
        return str(ip_address(value))
    if field == "source_ip":
        address = ip_address(value)
        return str(getattr(address, "ipv4_mapped", None) or address)
    if field == "sha256":
        if not re.fullmatch(r"[a-f0-9]{64}", value, flags=re.IGNORECASE):
            raise ValueError
        return value.lower()
    return value


def export_fields(indexed: dict[str, Any], artifact: ArtifactType, warnings: list[str]) -> None:
    # UtcTime is explicitly UTC in Sysmon, even in exports without a suffix.
    for key in ("utctime", "utc_time"):
        value = indexed.get(key)
        if isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?", value.strip()):
            indexed[key] = value.strip() + "Z"
    if artifact == ArtifactType.FILE and indexed.get("targetfilename"):
        # Sysmon file creation records also include the image of the writer.
        indexed.pop("image", None)
    if artifact == ArtifactType.NETWORK and "owningprocess" in indexed:
        indexed.setdefault("process_id", indexed["owningprocess"])
    if artifact == ArtifactType.SYSTEM:
        indexed.setdefault("event_id", indexed.get("id"))
    if artifact == ArtifactType.PROCESS and not any(k in indexed for k in ALIASES["timestamp"]):
        indexed["timestamp"] = indexed.get("creationdate", indexed.get("starttime"))
    hashes = indexed.get("hashes")
    if isinstance(hashes, str):
        values = []
        for pair in hashes.split(","):
            name, separator, value = pair.partition("=")
            if separator and name.strip().lower() == "sha256":
                values.append(value.strip().lower())
        if values:
            existing = [str(indexed[k]).strip().lower() for k in ALIASES["sha256"] if indexed.get(k)]
            if len(set(values + existing)) == 1:
                indexed["sha256"] = values[0]
            else:
                for key in ALIASES["sha256"]:
                    indexed.pop(key, None)
                warnings.append("Conflicting SHA-256 values.")


def normalize_record(reference: str, row: Any, artifact: ArtifactType) -> ParsedRecord:
    if not isinstance(row, dict):
        raise EvidenceFormatError(f"The record at {reference} is not an object.")
    indexed: dict[str, Any] = {}
    for key, value in row.items():
        name = canonical_key(key)
        if name in indexed:
            raise EvidenceFormatError(f"The record at {reference} has conflicting column names.")
        indexed[name] = value

    attributes: dict[str, str | int] = {}
    warnings: list[str] = []
    export_fields(indexed, artifact, warnings)
    aliases_by_field = ALIASES
    if artifact == ArtifactType.SYSTEM:
        aliases_by_field = ALIASES | SECURITY_ALIASES
    for field, aliases in aliases_by_field.items():
        raw_values = [indexed[alias] for alias in aliases if alias in indexed]
        values = [value for value in raw_values if value is not None and not (isinstance(value, str) and not value.strip())]
        if field in SECURITY_ALIASES:
            values = [value for value in values if not (isinstance(value, str) and value.strip() == "-")]
        if not values:
            continue
        try:
            normalized = {normalize_value(field, value) for value in values}
        except (ValueError, OverflowError, OSError):
            warnings.append(f"Invalid {field.replace('_', ' ')}.")
            continue
        if len(normalized) > 1:
            warnings.append(f"Conflicting {field.replace('_', ' ')} values.")
            continue
        attributes[field] = normalized.pop()

    if "filename" not in attributes and isinstance(file_path := attributes.get("file_path"), str):
        if derived := PureWindowsPath(file_path).name:
            attributes["filename"] = derived
    if not attributes:
        warnings.append("No supported metadata found in this record.")
    return ParsedRecord(reference, attributes, warnings)


def parse_evidence(content: bytes, suffix: str, artifact: ArtifactType) -> list[ParsedRecord]:
    records: list[ParsedRecord] = []
    for reference, row in source_rows(decode_text(content), suffix, artifact):
        if len(records) >= MAX_RECORDS:
            raise EvidenceFormatError(f"An upload can contain at most {MAX_RECORDS:,} records.")
        records.append(normalize_record(reference, row, artifact))
    if not any(record.attributes for record in records):
        raise EvidenceFormatError("The file contains no supported evidence metadata.")
    return records
