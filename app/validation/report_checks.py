"""Checks a generated report against the evidence it was built from."""

from __future__ import annotations

import re

from app.schemas.events import NormalizedEvent
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline
from app.validation.models import CheckResult, Problem

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HIGH_SEVERITIES = {"HIGH", "CRITICAL"}


def _report_text(report: InvestigationReport) -> list[str]:
    texts = [
        report.executive_summary,
        report.classification,
        report.root_cause_hypothesis,
        report.impact,
        *(step.description for step in report.attack_progression),
        *(technique.name for technique in report.mitre_techniques),
        *report.containment,
        *report.remediation,
        *report.lessons_learned,
        *report.limitations,
    ]
    return texts


def check_report(report: InvestigationReport, timeline: Timeline, events: list[NormalizedEvent]) -> CheckResult:
    problems: list[Problem] = []
    entries = {e.source_event_id: e for e in timeline.entries if e.source_event_id}
    known_ids = set(entries) | set(timeline.missing_timestamp_event_ids)
    has_hypotheses = bool(timeline.hypotheses)

    for step in report.attack_progression:
        for event_id in step.event_ids:
            if event_id not in known_ids:
                problems.append(Problem(
                    code="UNKNOWN_EVENT_ID",
                    message=f"A step cites unknown event '{event_id}'.",
                ))
            elif step.status == "CONFIRMED" and event_id in entries and entries[event_id].status != "CONFIRMED":
                problems.append(Problem(
                    code="UNVERIFIED_CITATION",
                    message=f"A confirmed step cites '{event_id}', which is only an analyst observation.",
                ))

    for technique in report.mitre_techniques:
        for event_id in technique.evidence_event_ids:
            if event_id not in known_ids:
                problems.append(Problem(
                    code="UNKNOWN_EVENT_ID",
                    message=f"{technique.technique_id} cites unknown event '{event_id}'.",
                ))
        if not has_hypotheses:
            problems.append(Problem(
                code="TECHNIQUE_UNSUPPORTED",
                message=f"{technique.technique_id} is listed, but no rule-based pattern supports it.",
            ))

    if report.severity in HIGH_SEVERITIES and not has_hypotheses:
        problems.append(Problem(
            code="SEVERITY_UNSUPPORTED",
            message=f"Severity {report.severity} is set, but no pattern was found to justify it.",
            level="WARNING",
        ))

    known_ips = {ip for event in events for ip in (event.source_ip, event.destination_ip) if ip}
    mentioned_ips = {ip for text in _report_text(report) for ip in IPV4_RE.findall(text)}
    for ip in sorted(mentioned_ips - known_ips):
        problems.append(Problem(
            code="UNSUPPORTED_IP",
            message=f"The report mentions {ip}, which does not appear in the evidence.",
        ))

    if timeline.missing_timestamp_event_ids:
        problems.append(Problem(
            code="EVENTS_WITHOUT_TIME",
            message=f"{len(timeline.missing_timestamp_event_ids)} event(s) have no timestamp.",
            level="WARNING",
        ))
    if timeline.conflicts:
        problems.append(Problem(
            code="TIMESTAMP_CONFLICTS",
            message=f"{len(timeline.conflicts)} event(s) have conflicting timestamps.",
            level="WARNING",
        ))

    return CheckResult(problems=problems)