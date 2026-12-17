import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from app.evidence_parsing import ArtifactType, parse_evidence
from app.graph_rules import Artifact
from app.windows_security import ADMIN_ADDED, LOG_CLEARED, REPEATED_FAILURES, security_flags


def event(number, event_id, **changes):
    start = datetime(2026, 12, 16, 6, 0, tzinfo=UTC)
    entry = {
        "Computer": "WORKSTATION-3", "Channel": "Security",
        "ProviderName": "Microsoft-Windows-Security-Auditing",
        "Timestamp": (start + timedelta(seconds=number)).isoformat(),
        "RecordId": number, "EventID": event_id, "TargetUserName": "Nina",
        "TargetDomainName": "Office", "SourceIp": "10.0.0.22", "LogonType": 10,
    } | changes
    row, = parse_evidence(json.dumps(entry).encode(), "json", ArtifactType.SYSTEM)
    assert not row.warnings
    return Artifact(f"event-{number}", "upload", ArtifactType.SYSTEM, "#", row.attributes)


def test_five_failures_flag_only_the_success_and_reference_the_sources():
    failures = [event(number, 4625) for number in range(1, 6)]
    signed_in = event(600, 4624, TargetUserName="nina", SourceIp="::ffff:10.0.0.22")
    subsequent = event(601, 4624)
    result = security_flags([subsequent, signed_in, *reversed(failures)])
    assert list(result) == [signed_in.id]
    assert result[signed_in.id].reason == REPEATED_FAILURES
    assert result[signed_in.id].supporting_records == tuple(failures)


@pytest.mark.parametrize("change", [
    {"Computer": "ANOTHER-PC"}, {"TargetUserName": "Dana"}, {"TargetDomainName": "Another"},
    {"SourceIp": "10.0.0.30"}, {"SourceIp": ""}, {"LogonType": 3}, {"Channel": "System"},
])
def test_sign_ins_do_not_combine_different_groups(change):
    failures = [event(number, 4625) for number in range(1, 6)]
    assert not security_flags([*failures, event(6, 4624, **change)])


def test_old_and_duplicate_failures_do_not_count():
    first = event(1, 4625)
    duplicates = [replace(first, id=f"copy-{number}") for number in range(5)]
    assert not security_flags([first, *duplicates, event(6, 4624)])
    failures = [event(number, 4625) for number in range(1, 6)]
    assert not security_flags([*failures, event(602, 4624)])


def test_admin_and_log_clear_require_the_correct_group_and_security_provider():
    remote = event(10, 4732, GroupSid="S-1-5-32-555", GroupName="Administrators")
    admin = event(11, 4732, GroupSid="S-1-5-32-544", GroupName="Administratoren")
    wrong_provider = event(12, 1102)
    wrong_channel = event(13, 1102, ProviderName="Microsoft-Windows-Eventlog", Channel="System")
    cleared = event(14, 1102, ProviderName="Microsoft-Windows-Eventlog")
    flags = security_flags([remote, admin, wrong_provider, wrong_channel, cleared])
    assert {key: flag.reason for key, flag in flags.items()} == {admin.id: ADMIN_ADDED, cleared.id: LOG_CLEARED}
