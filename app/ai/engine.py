"""Runs the investigation: build evidence, ask the provider, validate the answer."""

from __future__ import annotations

from pydantic import ValidationError

from app.ai.evidence import build_pack
from app.ai.providers import DemoProvider, InvestigationProvider
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline


class InvestigationError(ValueError):
    """Provider output is malformed or cites evidence that does not exist."""


def _cited_ids(report: InvestigationReport) -> set[str]:
    ids: set[str] = set()
    for step in report.attack_progression:
        ids.update(step.event_ids)
    for technique in report.mitre_techniques:
        ids.update(technique.evidence_event_ids)
    return ids


def run_investigation(timeline: Timeline, provider: InvestigationProvider | None = None) -> InvestigationReport:
    provider = provider or DemoProvider()
    pack = build_pack(timeline)
    raw = provider.generate(pack)

    try:
        report = InvestigationReport.model_validate(raw)
    except ValidationError as exc:
        raise InvestigationError(
            f"Provider output failed schema validation ({exc.error_count()} error(s))"
        ) from exc

    known = {e.source_event_id for e in timeline.entries if e.source_event_id}
    known.update(timeline.missing_timestamp_event_ids)
    unknown = _cited_ids(report) - known
    if unknown:
        raise InvestigationError(f"Report cites unknown event IDs: {sorted(unknown)[:10]}")

    return report