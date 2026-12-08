"""Phase 5 tests: ordering, gaps, conflicts, hypotheses, and the chart."""

from __future__ import annotations

from pathlib import Path

import plotly.graph_objects as go
import pytest

from app.ingestion.pipeline import ingest_notes, ingest_upload
from app.timeline.builder import build_timeline
from app.timeline.chart import build_figure
from app.verification.verifier import extract_and_verify

LIMIT = 10_000
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_CSV = PROJECT_ROOT / "data" / "synthetic" / "events.csv"

HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"

BRUTE_ROWS = [
    f"EVT-{i},2026-11-01T08:{i:02d}:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"
    for i in range(1, 13)
]


def _events(rows: list[str]):
    text = HEADER + "\n" + "\n".join(rows) + "\n"
    return ingest_upload("sample.csv", text.encode("utf-8"), LIMIT).events


def test_entries_are_sorted_chronologically() -> None:
    events = _events([
        "EVT-2,2026-11-01T12:00:00Z,logon,,,bob,WS-2,Later,",
        "EVT-1,2026-11-01T08:00:00Z,logon,,,alice,WS-1,Earlier,",
    ])
    timeline = build_timeline(events)
    assert [e.source_event_id for e in timeline.entries] == ["EVT-1", "EVT-2"]


def test_missing_timestamp_is_listed_separately() -> None:
    events = _events([
        "EVT-1,2026-11-01T08:00:00Z,logon,,,alice,WS-1,Known,",
        "EVT-9,,logon,,,bob,WS-2,No time,",
    ])
    timeline = build_timeline(events)
    assert timeline.missing_timestamp_event_ids == ["EVT-9"]
    assert len(timeline.entries) == 1


def test_same_event_id_with_different_timestamps_is_a_conflict() -> None:
    events = _events([
        "EVT-1,2026-11-01T08:00:00Z,logon,,,alice,WS-1,First,",
        "EVT-1,2026-11-01T09:00:00Z,logon,,,alice,WS-1,Second,",
    ])
    assert len(build_timeline(events).conflicts) == 1


def test_large_gap_is_reported() -> None:
    events = _events([
        "EVT-1,2026-11-01T08:00:00Z,logon,,,alice,WS-1,A,",
        "EVT-2,2026-11-02T04:00:00Z,logon,,,bob,WS-2,B,",
    ])
    gaps = build_timeline(events).gaps
    assert len(gaps) == 1
    assert gaps[0].hours == 20.0


def test_analyst_notes_are_marked_as_observations() -> None:
    notes = ingest_notes("2026-11-01T10:00:00Z analyst saw alice logging in from 203.0.113.5")
    timeline = build_timeline(notes.events)
    assert timeline.entries[0].status == "ANALYST_OBSERVATION"


def test_verified_iocs_are_attached_to_their_event() -> None:
    events = _events(["EVT-1,2026-11-01T08:00:00Z,logon,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"])
    entry = build_timeline(events, extract_and_verify(events)).entries[0]
    assert "ipv4:203.0.113.5" in entry.related_iocs


def test_failure_burst_becomes_a_hypothesis_not_a_confirmed_event() -> None:
    timeline = build_timeline(_events(BRUTE_ROWS))
    assert len(timeline.hypotheses) == 1
    assert timeline.hypotheses[0].status == "HYPOTHESIS"
    assert "brute_force_burst" in timeline.hypotheses[0].evidence_reference
    assert all(entry.status == "CONFIRMED" for entry in timeline.entries)


def test_figure_builds_with_hypothesis_trace() -> None:
    figure = build_figure(build_timeline(_events(BRUTE_ROWS)), utc_offset_minutes=330, zone_label="IST")
    assert isinstance(figure, go.Figure)
    names = [trace.name for trace in figure.data]
    assert "Authentication" in names
    assert "Hypotheses (unconfirmed)" in names


def test_phase2_timeline_and_rules() -> None:
    if not SYNTHETIC_CSV.exists():
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    events = ingest_upload("events.csv", SYNTHETIC_CSV.read_bytes(), max_bytes=10 * 1024 * 1024).events
    timeline = build_timeline(events, extract_and_verify(events))

    assert len(timeline.entries) == len(events)
    assert timeline.missing_timestamp_event_ids == []
    assert timeline.conflicts == []
    stamps = [entry.timestamp for entry in timeline.entries]
    assert stamps == sorted(stamps)

    rules = {h.evidence_reference for h in timeline.hypotheses}
    assert "rule: brute_force_burst" in rules
    assert "rule: privilege_change_burst" in rules
    assert "rule: malware_then_process" in rules