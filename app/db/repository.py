"""Saves analysis results to the database. Personal fields are pseudonymized before saving."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Case, CaseIOC
from app.privacy.pseudonymize import build_mapping, load_key, scrub_indicators, scrub_report


def save_case(session: Session, name: str, analysis, key: bytes | None = None) -> Case:
    key = key or load_key()
    mapping = build_mapping(analysis.timeline, analysis.indicators, key)
    report = scrub_report(analysis.report, mapping) if analysis.report else None

    case = Case(
        name=name,
        total_events=len(analysis.events),
        severity=report.severity if report else "",
        classification=report.classification if report else "",
        report_checks_passed=bool(analysis.report_check and analysis.report_check.passed),
        report_json=report.model_dump_json() if report else "",
    )

    seen: set[tuple[str, str]] = set()
    for item in scrub_indicators(analysis.indicators, mapping):
        if item.status != "VERIFIED":
            continue
        pair = (item.indicator_type, item.value)
        if pair in seen:
            continue
        seen.add(pair)
        case.iocs.append(CaseIOC(indicator_type=item.indicator_type, value=item.value))

    session.add(case)
    session.commit()
    return case


def list_cases(session: Session) -> list[Case]:
    stmt = select(Case).order_by(Case.created_at.desc(), Case.id.desc())
    return list(session.scalars(stmt))


def find_cases_with_ioc(session: Session, value: str) -> list[Case]:
    stmt = select(Case).join(CaseIOC).where(CaseIOC.value == value).distinct()
    return list(session.scalars(stmt))