"""Phase 7 tests: upload checks report every problem, and report checks catch unsupported claims."""

from __future__ import annotations

from app.ai.engine import run_investigation
from app.ingestion.pipeline import ingest_notes, ingest_upload
from app.schemas.investigation import InvestigationReport
from app.timeline.builder import build_timeline
from app.validation.report_checks import check_report
from app.validation.upload_checks import check_upload
from app.verification.verifier import extract_and_verify

LIMIT = 10_000
HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"

BRUTE_ROWS = [
    f"EVT-{i},2026-11-01T08:{i:02d}:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"
    for i in range(1, 13)
]


def _build(rows: list[str]):
    text = HEADER + "\n" + "\n".join(rows) + "\n"
    events = ingest_upload("sample.csv", text.encode("utf-8"), LIMIT).events
    return build_timeline(events, extract_and_verify(events)), events


def _report(**overrides) -> InvestigationReport:
    data = {
        "executive_summary": "Summary",
        "classification": "Test",
        "severity": "LOW",
        "root_cause_hypothesis": "Unknown",
        "impact": "None observed",
    }
    data.update(overrides)
    return InvestigationReport(**data)


# Upload checks

def test_empty_file_is_rejected() -> None:
    result = check_upload("a.csv", b"", 1000)
    assert result.codes() == ["EMPTY_FILE"]
    assert not result.passed


def test_unsupported_extension_is_rejected() -> None:
    assert "UNSUPPORTED_EXTENSION" in check_upload("a.exe", b"hello", 1000).codes()


def test_oversized_file_is_rejected() -> None:
    assert "FILE_TOO_LARGE" in check_upload("a.csv", b"x" * 20, 10).codes()


def test_invalid_json_is_rejected() -> None:
    result = check_upload("a.json", b"{bad", 1000)
    assert "INVALID_JSON" in result.codes()


def test_non_utf8_file_is_rejected() -> None:
    assert "NOT_UTF8" in check_upload("a.csv", b"\xff\xfe\xfa", 1000).codes()


def test_csv_without_timestamp_is_only_a_warning() -> None:
    result = check_upload("a.csv", b"event_id,event_type,hostname\nEVT-1,logon,WS-1\n", 1000)
    assert "MISSING_TIMESTAMP_COLUMN" in result.codes()
    assert result.passed


def test_valid_csv_has_no_problems() -> None:
    result = check_upload("a.csv", b"event_id,timestamp,event_type\nEVT-1,2026-11-01T08:00:00Z,logon\n", 1000)
    assert result.codes() == []
    assert result.passed


# Report checks

def test_demo_report_passes_checks() -> None:
    timeline, events = _build(BRUTE_ROWS)
    report = run_investigation(timeline)
    assert check_report(report, timeline, events).passed


def test_confirmed_step_citing_analyst_note_is_flagged() -> None:
    notes = ingest_notes("2026-11-01T10:00:00Z analyst saw alice logging in from 203.0.113.5")
    timeline = build_timeline(notes.events, extract_and_verify(notes.events))
    event_id = timeline.entries[0].source_event_id
    report = _report(attack_progression=[{"description": "Login", "event_ids": [event_id], "status": "CONFIRMED"}])
    result = check_report(report, timeline, notes.events)
    assert "UNVERIFIED_CITATION" in result.codes()
    assert not result.passed


def test_ip_missing_from_evidence_is_flagged() -> None:
    timeline, events = _build(BRUTE_ROWS)
    report = _report(containment=["Block 198.51.100.77 at the firewall"])
    result = check_report(report, timeline, events)
    assert "UNSUPPORTED_IP" in result.codes()
    assert not result.passed


def test_high_severity_without_pattern_is_a_warning() -> None:
    timeline, events = _build(["EVT-1,2026-11-01T08:00:00Z,logon,,,alice,WS-1,Normal logon,"])
    result = check_report(_report(severity="HIGH"), timeline, events)
    assert "SEVERITY_UNSUPPORTED" in result.codes()
    assert result.passed