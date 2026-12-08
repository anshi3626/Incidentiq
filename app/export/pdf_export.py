"""PDF export of the investigation report. Same content as the Markdown export."""

from __future__ import annotations

import io
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.dashboard.services import report_sections
from app.export.markdown_export import DISCLAIMER
from app.schemas.indicators import Indicator
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline

BOLD_RE = re.compile(r"\*\*(.+?)\*\*")


def _paragraph_markup(line: str) -> str:
    # Escape first, so log text can never inject PDF markup. Then allow only bold and bullets.
    text = BOLD_RE.sub(r"<b>\1</b>", escape(line))
    if text.startswith("- "):
        text = "&bull; " + text[2:]
    return text


def build_pdf(report: InvestigationReport, timeline: Timeline, indicators: list[Indicator]) -> bytes:
    styles = getSampleStyleSheet()
    story = [
        Paragraph("IncidentIQ Report", styles["Title"]),
        Paragraph(escape(DISCLAIMER), styles["Italic"]),
        Spacer(1, 12),
    ]

    for title, body in report_sections(report):
        story.append(Paragraph(escape(title), styles["Heading2"]))
        for line in body.split("\n"):
            if line.strip():
                story.append(Paragraph(_paragraph_markup(line), styles["BodyText"]))
            else:
                story.append(Spacer(1, 4))

    story.append(Paragraph("Timeline summary", styles["Heading2"]))
    story.append(Paragraph(
        escape(
            f"Entries: {len(timeline.entries)}. "
            f"Hypotheses (unconfirmed): {len(timeline.hypotheses)}. "
            f"Gaps over 12 hours: {len(timeline.gaps)}."
        ),
        styles["BodyText"],
    ))

    story.append(Paragraph("Verified IOCs", styles["Heading2"]))
    verified = [item for item in indicators if item.status == "VERIFIED"]
    if verified:
        data = [["Type", "Value", "Source event"]]
        data += [[item.indicator_type, item.value, item.source_event_id or "-"] for item in verified]
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("No verified IOCs.", styles["BodyText"]))

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title="IncidentIQ Report",
        leftMargin=40,
        rightMargin=40,
        topMargin=40,
        bottomMargin=40,
    )
    doc.build(story)
    return buffer.getvalue()