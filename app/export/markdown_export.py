"""Markdown export of the investigation report, with the disclaimer at the top."""

from __future__ import annotations

from app.dashboard.services import report_sections
from app.schemas.indicators import Indicator
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline

DISCLAIMER = (
    "Synthetic or demo data only. Hypotheses and generated text need analyst validation "
    "before use. No automated action was taken on any system."
)


def build_markdown(report: InvestigationReport, timeline: Timeline, indicators: list[Indicator]) -> str:
    lines = ["# IncidentIQ Report", "", f"> {DISCLAIMER}", ""]
    for title, body in report_sections(report):
        lines += [f"## {title}", "", body, ""]

    lines += [
        "## Timeline summary",
        "",
        f"- Entries: {len(timeline.entries)}",
        f"- Hypotheses (unconfirmed): {len(timeline.hypotheses)}",
        f"- Gaps over 12 hours: {len(timeline.gaps)}",
        "",
        "## Verified IOCs",
        "",
    ]
    verified = [item for item in indicators if item.status == "VERIFIED"]
    if verified:
        lines += ["| Type | Value | Source event |", "|---|---|---|"]
        lines += [f"| {item.indicator_type} | `{item.value}` | {item.source_event_id or '-'} |" for item in verified]
    else:
        lines.append("No verified IOCs.")
    return "\n".join(lines) + "\n"