"""Phase 8 tests cover the dashboard services. The Streamlit page is checked by running it."""

from __future__ import annotations

import pytest

from app.dashboard.services import (
    SAMPLE_PATH,
    analyse_upload,
    indicator_rows,
    report_sections,
    timeline_rows,
)

MAX_BYTES = 10 * 1024 * 1024
HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"

BRUTE_ROWS = [
    f"EVT-{i},2026-11-01T08:{i:02d}:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"
    for i in range(1, 13)
]


def _csv(rows: list[str]) -> bytes:
    return (HEADER + "\n" + "\n".join(rows) + "\n").encode("utf-8")


def test_bad_extension_stops_before_analysis() -> None:
    outcome = analyse_upload("evil.exe", b"hello", MAX_BYTES)
    assert outcome.analysis is None
    assert not outcome.upload_check.passed


def test_valid_upload_produces_timeline_and_report() -> None:
    analysis = analyse_upload("sample.csv", _csv(BRUTE_ROWS), MAX_BYTES).analysis
    assert analysis is not None
    assert len(analysis.timeline.hypotheses) == 1
    assert analysis.report is not None
    assert analysis.report_check is not None
    assert analysis.report_check.passed


def test_indicator_filter_returns_only_the_selected_status() -> None:
    analysis = analyse_upload("sample.csv", _csv(BRUTE_ROWS), MAX_BYTES).analysis
    rows = indicator_rows(analysis.indicators, "VERIFIED")
    assert rows
    assert all(row["status"] == "VERIFIED" for row in rows)


def test_timeline_rows_match_entries() -> None:
    analysis = analyse_upload("sample.csv", _csv(BRUTE_ROWS), MAX_BYTES).analysis
    assert len(timeline_rows(analysis.timeline)) == len(analysis.timeline.entries)


def test_report_has_eight_lettered_sections() -> None:
    analysis = analyse_upload("sample.csv", _csv(BRUTE_ROWS), MAX_BYTES).analysis
    titles = [title for title, _ in report_sections(analysis.report)]
    assert len(titles) == 8
    assert titles[0].startswith("A.")
    assert titles[-1].startswith("H.")


def test_phase2_sample_passes_report_checks() -> None:
    if not SAMPLE_PATH.exists():
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    analysis = analyse_upload("events.csv", SAMPLE_PATH.read_bytes(), MAX_BYTES).analysis
    assert analysis is not None
    assert analysis.report_check is not None
    assert analysis.report_check.passed            

def test_unique_verified_count_is_not_larger_than_total() -> None:
    from app.dashboard.services import indicator_status_counts, unique_verified_count

    analysis = analyse_upload("sample.csv", _csv(BRUTE_ROWS), MAX_BYTES).analysis
    total = indicator_status_counts(analysis.indicators).get("VERIFIED", 0)
    unique = unique_verified_count(analysis.indicators)
    assert 0 < unique <= total                              