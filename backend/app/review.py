"""Explainable review cues computed from the full graph before preview limits apply."""
from collections import defaultdict
from datetime import timedelta
import re

from .graph_rules import Artifact, Link, text, within


DOUBLE_EXTENSION = re.compile(r"\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(?:exe|scr|com|bat|cmd|js|vbs|ps1|msi)$", re.I)
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
DOCUMENT_NAME = "A download has a document or archive extension followed by an executable extension."
CHILD_SHELL = "A program linked to a download started a command interpreter within ten minutes of launch. The execution link is inferred."
SHELL_NETWORK = "That command interpreter also opened a network connection within five minutes of starting."


def review_notes(artifacts: list[Artifact], links: list[Link]) -> dict[str, list[str]]:
    records = {item.id: item for item in artifacts}
    notes: dict[str, list[str]] = defaultdict(list)
    downloaded = {link.target for link in links if link.kind == "saved_as"}
    launched = {link.target for link in links if link.kind == "executed_as" and link.source in downloaded}
    connections = {
        link.source for link in links if link.kind == "opened_connection"
        and within(records[link.source], records[link.target], timedelta(minutes=5))
    }
    for item in artifacts:
        if item.kind == "download" and DOUBLE_EXTENSION.search(text(item, "filename")):
            notes[item.id].append(DOCUMENT_NAME)
    for link in links:
        if link.kind != "started_process" or link.source not in launched:
            continue
        child = records[link.target]
        if text(child, "filename").casefold() not in SHELLS:
            continue
        if within(records[link.source], child, timedelta(minutes=10)):
            notes[child.id].append(CHILD_SHELL)
            if child.id in connections:
                notes[child.id].append(SHELL_NETWORK)
    return dict(notes)
