from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from .graph_rules import Artifact, host, text, timestamp


SECURITY_AUDITING = "microsoft-windows-security-auditing"
WINDOWS_EVENTLOG = "microsoft-windows-eventlog"
ADMINISTRATORS_SID = "s-1-5-32-544"
FAILURE_THRESHOLD = 5
SIGN_IN_WINDOW = timedelta(minutes=10)
LOCAL_SIGN_INS = {"2", "7", "11"}

REPEATED_FAILURES = "Five failed sign-ins preceded this success within ten minutes for the same account and sign-in source."
ADMIN_ADDED = "An account was added to the built-in Windows Administrators group."
LOG_CLEARED = "The Windows Security log was cleared."


@dataclass(frozen=True)
class SecurityFlag:
    reason: str
    supporting_records: tuple[Artifact, ...] = ()


def sign_in_key(record: Artifact) -> tuple[str, ...] | None:
    computer = host(record)
    domain = text(record, "target_domain").casefold()
    account = text(record, "target_account").casefold()
    logon_type = text(record, "logon_type")
    source = text(record, "source_ip")
    if not computer or any(item in {"", "-", "unknown", "n/a", "null"} for item in (domain, account, logon_type)):
        return None
    if source in {"", "0.0.0.0", "::"}:
        if logon_type not in LOCAL_SIGN_INS:
            return None
        source = "local"
    return computer, domain, account, logon_type, source


def security_flags(records: list[Artifact]) -> dict[str, SecurityFlag]:
    flags: dict[str, SecurityFlag] = {}
    sign_ins: list[tuple[datetime, int, Artifact]] = []
    for record in records:
        if record.kind != "system_log" or text(record, "channel").casefold() != "security":
            continue
        provider = text(record, "provider").casefold()
        event = record.attributes.get("event_id")
        if provider == WINDOWS_EVENTLOG and event == "1102":
            flags[record.id] = SecurityFlag(LOG_CLEARED)
        elif provider == SECURITY_AUDITING and event == "4732":
            if text(record, "group_sid").casefold() == ADMINISTRATORS_SID:
                flags[record.id] = SecurityFlag(ADMIN_ADDED)
        elif provider == SECURITY_AUDITING and event in {"4624", "4625"}:
            observed = timestamp(record)
            row_number = text(record, "event_record_id")
            if observed is not None and row_number.isascii() and row_number.isdecimal() and len(row_number) <= 20:
                sign_ins.append((observed, int(row_number), record))

    # Record numbers are scoped to a computer's Security log. Time disambiguates
    # numbers reused after the log is cleared and provides the detection window.
    seen: set[tuple[str, datetime, int]] = set()
    failures: dict[tuple[str, ...], deque[tuple[datetime, Artifact]]] = defaultdict(
        lambda: deque(maxlen=FAILURE_THRESHOLD)
    )
    for observed, row_number, record in sorted(sign_ins, key=lambda entry: (entry[0], entry[1], entry[2].id)):
        key = sign_in_key(record)
        if key is None:
            continue
        event_key = (key[0], observed, row_number)
        if event_key in seen:
            continue
        seen.add(event_key)
        if record.attributes["event_id"] == "4625":
            failures[key].append((observed, record))
            continue
        recent = failures.pop(key, ())
        if len(recent) == FAILURE_THRESHOLD and observed - recent[0][0] <= SIGN_IN_WINDOW:
            flags[record.id] = SecurityFlag(REPEATED_FAILURES, tuple(item for _, item in recent))
    return flags
