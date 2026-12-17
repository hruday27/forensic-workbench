from datetime import datetime, timedelta, timezone
from functools import cache
from html import escape
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle

if TYPE_CHECKING:
    from .reports import ReportView


NAVY = colors.HexColor("#112840")
BLUE = colors.HexColor("#295480")
MUTED = colors.HexColor("#45576b")
WIDTH = A4[0] - 92
RELATIONSHIPS = {
    "saved_as": "Saved as", "executed_as": "Ran as", "opened_connection": "Opened connection",
    "referred_download": "Referred download", "started_process": "Started process",
    "recorded_event": "Referenced in event", "created_file": "Created file",
}
IST = timezone(timedelta(hours=5, minutes=30), "IST")


@cache
def fonts() -> set[int]:
    directory = Path(reportlab.__file__).parent / "fonts"
    normal = TTFont("Report", str(directory / "Vera.ttf"))
    pdfmetrics.registerFont(normal)
    pdfmetrics.registerFont(TTFont("ReportBold", str(directory / "VeraBd.ttf")))
    return set(normal.face.charToGlyph)


def readable(value: object) -> str:
    return str(value).replace("_", " ").replace(".", " ")


def moment(value: datetime | str | None) -> str:
    if value is None:
        return "None recorded"
    parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
    return parsed.astimezone(IST).strftime("%d %b %Y %H:%M:%S IST")


def safe_text(value: object) -> str:
    coverage = fonts()
    normalized = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    normalized = normalized.translate(str.maketrans({character: "-" for character in "‐‑‒–—"}))
    return escape("".join(
        character if ord(character) in coverage or character == "\n" else f"[U+{ord(character):04X}]"
        for character in normalized
    )).replace("\n", "<br/>")


def render_pdf(report: "ReportView") -> bytes:
    fonts()
    base = ParagraphStyle("body", fontName="Report", fontSize=9.5, leading=14, textColor=NAVY, spaceAfter=6)
    title = ParagraphStyle("title", parent=base, fontName="ReportBold", fontSize=23, leading=29, spaceAfter=8)
    heading = ParagraphStyle("heading", parent=base, fontName="ReportBold", fontSize=13, leading=18,
                             spaceBefore=13, spaceAfter=5, keepWithNext=True)
    kicker = ParagraphStyle("kicker", parent=base, fontName="ReportBold", fontSize=8, textColor=BLUE, spaceAfter=10)
    cell = ParagraphStyle("cell", parent=base, fontSize=8, leading=12, spaceAfter=0)
    header = ParagraphStyle("header", parent=cell, fontName="ReportBold", textColor=colors.white)

    def paragraph(value, style=base):
        return Paragraph(safe_text(value), style)

    def table(labels, rows, proportions):
        elements = [[paragraph(label, header) for label in labels]]
        elements.extend([paragraph(value, cell) for value in row] for row in rows)
        grid = LongTable(elements, colWidths=[WIDTH * part for part in proportions], repeatRows=1, hAlign="LEFT")
        grid.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), BLUE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f1f5fa"), colors.white]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0dbe5")),
        ]))
        return grid

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#c8d3df"))
        canvas.line(46, 43, A4[0] - 46, 43)
        canvas.setFont("Report", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(46, 29, f"{report.case.reference} | Investigation report")
        canvas.drawRightString(A4[0] - 46, 29, f"Page {doc.page}")
        canvas.restoreState()

    findings = report.findings
    direct_count, connected_count = len(findings.direct), len(findings.connected)
    review_count = sum(result.needs_review for result in findings.connected)
    story = [
        paragraph("FORENSIC WORKBENCH", kicker),
        paragraph("Investigation report", title),
        paragraph(report.case.title, heading),
        paragraph(f"{report.case.reference} | {readable(report.case.status).title()} | Prepared by {report.author}"),
        table(["Case opened", "Case updated", "Report generated"], [[
            moment(report.case.created_at), moment(report.case.updated_at), moment(report.created_at),
        ]], [1 / 3] * 3),
        paragraph("Saved investigation query", heading),
        paragraph(f"Saved {moment(report.search_saved_at)} | Depth {report.criteria.depth} | Evidence type {readable(report.criteria.evidence_type or 'all')}"),
    ]
    if report.criteria.start_time or report.criteria.end_time:
        story.append(paragraph(f"From {moment(report.criteria.start_time)} | Through {moment(report.criteria.end_time)}"))
    for condition in report.criteria.conditions:
        value = condition.value if condition.value is not None else "Hidden"
        story.append(paragraph(f"{readable(condition.field).title()} | {condition.mode} | {value}"))
    story.extend((
        paragraph("Investigator conclusions", heading),
        paragraph(report.conclusions or "No investigator conclusions recorded."),
        paragraph("Machine-generated findings", heading),
        paragraph(f"{direct_count} direct {'match' if direct_count == 1 else 'matches'} | "
                  f"{connected_count} connected {'record' if connected_count == 1 else 'records'} | "
                  f"{review_count} {'requires' if review_count == 1 else 'require'} review"),
    ))
    if findings.graph_state in ("pending", "stale", "unavailable"):
        story.append(paragraph(f"The graph was {findings.graph_state} at generation. Connected results are unavailable for this snapshot."))
    if findings.direct_limited or findings.connected_limited:
        story.append(paragraph("The search result limit was reached. This snapshot contains the returned selection."))

    for item in findings.direct:
        record = item.record
        story.extend((
            paragraph(f"Direct match | {readable(record.kind).title()} | {record.source_reference}", heading),
            paragraph(f"Record {record.id} | Upload {record.upload_id} | Event {moment(record.timestamp)}"),
        ))
        if item.matches:
            story.append(paragraph("Matching fields - " + ", ".join(
                f"{readable(match.field)} ({match.mode})" for match in item.matches
            )))
    for item in findings.connected:
        record = item.record
        classification = "Needs review" if item.needs_review else "Source-linked path"
        story.extend((
            paragraph(f"Connected | {readable(record.kind).title()} | {classification}", heading),
            paragraph(f"Record {record.id} | Upload {record.upload_id} | Event {moment(record.timestamp)}"),
        ))
        story.append(table(["Step", "Relationship", "Correlation explanation"], [
            [str(index), f"{readable(step.parent.kind)} {'->' if step.forward else '<-'} {readable(step.child.kind)}\n"
                         f"{RELATIONSHIPS[step.kind]} | {readable(step.confidence)}",
             step.explanation]
            for index, step in enumerate(item.path, 1)
        ], [0.09, 0.36, 0.55]))

    story.append(paragraph("Evidence integrity and original access", heading))
    if report.integrity:
        story.append(table(["Upload ID / SHA-256", "Latest integrity check", "Original download policy"], [
            [f"{row.upload_id}\n{row.sha256}", f"{row.status.title()}\n{moment(row.checked_at)}" +
             (f"\n{readable(row.reason)}" if row.reason else ""),
             "Allowed for case investigators" if row.originals_allowed else "Restricted"]
            for row in report.integrity
        ], [0.46, 0.31, 0.23]))
    else:
        story.append(paragraph("No uploads in the selected results."))

    for label, events in (("Recent original access decisions", report.access_decisions), ("Recent relevant audit events", report.audit)):
        story.append(paragraph(label, heading))
        if events:
            story.append(table(["Time", "Action / upload", "Decision"], [
                [moment(row.created_at), readable(row.action) + (f"\n{row.evidence_id}" if row.evidence_id else ""),
                 f"{row.outcome.title()} - {readable(row.reason)}"]
                for row in events
            ], [0.25, 0.42, 0.33]))
        else:
            story.append(paragraph("None recorded for this selection."))
    story.append(Spacer(1, 8))

    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=A4, leftMargin=46, rightMargin=46, topMargin=46, bottomMargin=58,
                                 title=f"{report.case.reference} Investigation report", author="Forensic Workbench")
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
