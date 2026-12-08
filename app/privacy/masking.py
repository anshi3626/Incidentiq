"""Masked view of an analysis. Personal fields are replaced with tokens, for display only.

Nothing is changed on disk. The raw analysis stays in memory on the local machine.
"""

from __future__ import annotations

from dataclasses import replace

from app.dashboard.services import Analysis
from app.privacy.pseudonymize import build_mapping, scrub_indicators, scrub_report, scrub_text
from app.schemas.timeline import TimelineEntry


def _mask_entry(entry: TimelineEntry, mapping: dict[str, str]) -> TimelineEntry:
    return entry.model_copy(update={
        "username": scrub_text(entry.username, mapping),
        "hostname": scrub_text(entry.hostname, mapping),
        "description": scrub_text(entry.description, mapping),
        "related_iocs": [scrub_text(ioc, mapping) for ioc in entry.related_iocs],
    })


def mask_analysis(analysis: Analysis, key: bytes) -> Analysis:
    mapping = build_mapping(analysis.timeline, analysis.indicators, key)
    timeline = analysis.timeline.model_copy(update={
        "entries": [_mask_entry(e, mapping) for e in analysis.timeline.entries],
        "hypotheses": [_mask_entry(h, mapping) for h in analysis.timeline.hypotheses],
    })
    report = scrub_report(analysis.report, mapping) if analysis.report else None
    return replace(
        analysis,
        timeline=timeline,
        indicators=scrub_indicators(analysis.indicators, mapping),
        report=report,
    )