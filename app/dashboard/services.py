"""Dashboard services. Plain functions with no Streamlit import, so the logic is tested without a browser."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from app.ai.engine import InvestigationError, run_investigation
from app.ingestion.pipeline import ingest_upload
from app.ingestion.validation import IngestionError
from app.schemas.events import NormalizedEvent
from app.schemas.indicators import Indicator
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline
from app.timeline.builder import build_timeline
from app.validation.models import CheckResult, Problem
from app.validation.report_checks import check_report
from app.validation.upload_checks import check_upload
from app.verification.verifier import extract_and_verify

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PATH = PROJECT_ROOT / "data" / "synthetic" / "events.csv"
UTC_OFFSET_IST = 330  # fixed offset, so no tzdata package is needed on Windows
STATUS_FILTERS = ["ALL", "VERIFIED", "NOT_FOUND", "INVALID_FORMAT", "NEEDS_REVIEW"]


@dataclass
class Analysis:
    events: list[NormalizedEvent]
    indicators: list[Indicator]
    timeline: Timeline
    issue_counts: dict[str, int]
    report: InvestigationReport | None
    report_check: CheckResult | None
    report_error: str | None = None


@dataclass
class UploadOutcome:
    upload_check: CheckResult
    analysis: Analysis | None = None


def load_sample_bytes() -> bytes | None:
    return SAMPLE_PATH.read_bytes() if SAMPLE_PATH.exists() else None


def analyse_upload(filename: str, content: bytes, max_bytes: int) -> UploadOutcome:
    upload_check = check_upload(filename, content, max_bytes)
    if not upload_check.passed:
        return UploadOutcome(upload_check=upload_check)

    try:
        result = ingest_upload(filename, content, max_bytes)
    except IngestionError as exc:
        upload_check.problems.append(Problem(code="INGESTION_FAILED", message=str(exc)))
        return UploadOutcome(upload_check=upload_check)

    events = result.events
    indicators = extract_and_verify(events)
    timeline = build_timeline(events, indicators)

    report = None
    report_check = None
    report_error = None
    try:
        report = run_investigation(timeline)
        report_check = check_report(report, timeline, events)
    except InvestigationError as exc:
        report_error = str(exc)

    analysis = Analysis(
        events=events,
        indicators=indicators,
        timeline=timeline,
        issue_counts=dict(result.issue_counts),
        report=report,
        report_check=report_check,
        report_error=report_error,
    )
    return UploadOutcome(upload_check=upload_check, analysis=analysis)


def _stamp(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S")


def timeline_rows(timeline: Timeline) -> list[dict]:
    return [
        {
            "time (UTC)": _stamp(entry.timestamp),
            "event": entry.source_event_id or "-",
            "category": entry.category,
            "status": entry.status,
            "host": entry.hostname,
            "user": entry.username,
            "description": entry.description,
            "related IOCs": ", ".join(entry.related_iocs),
        }
        for entry in timeline.entries
    ]


def hypothesis_rows(timeline: Timeline) -> list[dict]:
    return [
        {
            "time (UTC)": _stamp(item.timestamp),
            "event": item.source_event_id or "-",
            "rule": item.evidence_reference.removeprefix("rule: "),
            "description": item.description,
        }
        for item in timeline.hypotheses
    ]


def gap_rows(timeline: Timeline) -> list[dict]:
    return [
        {"from (UTC)": _stamp(gap.start), "to (UTC)": _stamp(gap.end), "hours": gap.hours}
        for gap in timeline.gaps
    ]


def indicator_rows(indicators: list[Indicator], status: str = "ALL") -> list[dict]:
    selected = [item for item in indicators if status == "ALL" or item.status == status]
    return [
        {
            "value": item.value,
            "type": item.indicator_type,
            "status": item.status,
            "source event": item.source_event_id or "-",
            "internal": item.is_internal,
            "evidence": item.evidence_reference,
        }
        for item in selected
    ]


def indicator_status_counts(indicators: list[Indicator]) -> dict[str, int]:
    return dict(Counter(item.status for item in indicators))


def problem_rows(result: CheckResult | None) -> list[dict]:
    if result is None:
        return []
    return [{"level": p.level, "code": p.code, "message": p.message} for p in result.problems]


def _bullets(items: list[str]) -> str:
    return "\n".join(f"- {item}" for item in items) or "None recorded."


def report_sections(report: InvestigationReport) -> list[tuple[str, str]]:
    progression = "\n".join(
        f"{number}. {step.description} (events: {', '.join(step.event_ids)}; {step.status})"
        for number, step in enumerate(report.attack_progression, 1)
    ) or "No attack progression identified."
    techniques = "\n".join(
        f"- **{t.technique_id}** {t.name} (evidence: {', '.join(t.evidence_event_ids)})"
        for t in report.mitre_techniques
    ) or "No technique is supported by the evidence."
    return [
        ("A. Executive summary", report.executive_summary),
        ("B. Classification and severity",
         f"**Classification:** {report.classification}\n\n**Severity:** {report.severity}"),
        ("C. Root cause hypothesis", report.root_cause_hypothesis),
        ("D. Impact", report.impact),
        ("E. Attack progression", progression),
        ("F. MITRE ATT&CK techniques", techniques),
        ("G. Containment and remediation",
         f"**Containment**\n{_bullets(report.containment)}\n\n**Remediation**\n{_bullets(report.remediation)}"),
        ("H. Lessons learned and limitations",
         f"**Lessons learned**\n{_bullets(report.lessons_learned)}\n\n**Limitations**\n{_bullets(report.limitations)}"),
    ] 

def unique_verified_count(indicators: list[Indicator]) -> int:
    # Counts each (type, value) once, so one IP seen in many events is counted once.
    return len({(item.indicator_type, item.value) for item in indicators if item.status == "VERIFIED"})
