"""Phase 3 tests: validation, parsing, normalization, and the full pipeline."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.ingestion.pipeline import ingest_notes, ingest_upload
from app.ingestion.validation import IngestionError, safe_filename, validate_upload

LIMIT = 10_000
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_CSV = PROJECT_ROOT / "data" / "synthetic" / "events.csv"

HEADER = (
    "event_id,timestamp,event_type,source_ip,destination_ip,username,"
    "hostname,event_description,severity,action_taken,file_hash,source_system"
)

CSV_SAMPLE = (
    HEADER + "\n"
    "EVT-1,2026-11-01T10:00:00Z,authentication_failure,203.0.113.5,,alice,WS-1,Failed logon,medium,logged,,windows_security\n"
    "EVT-2,2026-11-01T09:00:00+05:30,authentication_success,203.0.113.5,,alice,WS-1,Logon ok,high,allowed,,windows_security\n"
    "EVT-3,,process_start,10.10.0.5,,bob,WS-2,Process started,info,allowed,,edr\n"
)


# ---------- Filename and upload validation ----------

def test_safe_filename_removes_path_parts() -> None:
    assert safe_filename("../../secret/evil.csv") == "evil.csv"


def test_safe_filename_replaces_unsafe_characters() -> None:
    assert safe_filename("my logs (1).csv") == "my_logs__1_.csv"


def test_validate_rejects_bad_extension() -> None:
    with pytest.raises(IngestionError):
        validate_upload("evil.exe", b"MZ", LIMIT)


def test_validate_rejects_oversized_file() -> None:
    with pytest.raises(IngestionError):
        validate_upload("a.csv", b"x" * 11, max_bytes=10)


def test_validate_rejects_empty_file() -> None:
    with pytest.raises(IngestionError):
        validate_upload("a.csv", b"", LIMIT)


def test_validate_rejects_non_utf8() -> None:
    with pytest.raises(IngestionError):
        validate_upload("a.txt", b"\xff\xfe\xfd", LIMIT)


# ---------- CSV ----------

def test_csv_timestamps_are_normalized_to_utc() -> None:
    result = ingest_upload("sample.csv", CSV_SAMPLE.encode(), LIMIT)
    assert result.events[0].timestamp == datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    # 09:00 at +05:30 is 03:30 UTC
    assert result.events[1].timestamp == datetime(2026, 11, 1, 3, 30, tzinfo=timezone.utc)
    assert result.events[0].event_id == "EVT-1"


def test_missing_timestamp_is_flagged() -> None:
    result = ingest_upload("sample.csv", CSV_SAMPLE.encode(), LIMIT)
    assert result.events[2].timestamp is None
    assert "missing_timestamp" in result.events[2].issues


def test_source_reference_is_kept() -> None:
    result = ingest_upload("sample.csv", CSV_SAMPLE.encode(), LIMIT)
    first = result.events[0]
    assert first.source.source_file == "sample.csv"
    assert first.source.record_number == 2  # line 2 (line 1 is the header)
    assert first.source.raw_record["username"] == "alice"


def test_malformed_csv_row_is_kept_and_flagged() -> None:
    text = "event_id,timestamp,username\nEVT-9,2026-11-01T10:00:00Z,alice,extra\n"
    result = ingest_upload("bad.csv", text.encode(), LIMIT)
    assert len(result.events) == 1
    assert any(issue.startswith("malformed_record") for issue in result.events[0].issues)


def test_duplicate_events_are_marked_not_dropped() -> None:
    text = (
        "event_id,timestamp,event_type,username\n"
        "EVT-A,2026-11-01T10:00:00Z,logon,alice\n"
        "EVT-B,2026-11-01T10:00:00Z,logon,alice\n"
    )
    result = ingest_upload("dupes.csv", text.encode(), LIMIT)
    assert len(result.events) == 2
    assert result.events[1].duplicate_of == "EVT-A"


# ---------- JSON ----------

def test_json_accepts_list_and_events_object() -> None:
    items = [{"event_id": "J-1", "timestamp": "2026-11-01T10:00:00Z", "event_type": "logon", "username": "alice"}]
    as_list = ingest_upload("list.json", json.dumps(items).encode(), LIMIT)
    as_object = ingest_upload("obj.json", json.dumps({"events": items}).encode(), LIMIT)
    assert len(as_list.events) == 1
    assert len(as_object.events) == 1


def test_invalid_json_is_rejected() -> None:
    with pytest.raises(IngestionError):
        ingest_upload("broken.json", b"{not json", LIMIT)


# ---------- TXT ----------

def test_txt_key_value_line_is_parsed() -> None:
    line = (
        '2026-11-01T10:00:00Z event_type=authentication_failure src_ip=203.0.113.9 '
        'user=alice action_taken="blocked by firewall"'
    )
    result = ingest_upload("auth.txt", line.encode(), LIMIT)
    event = result.events[0]
    assert event.source_ip == "203.0.113.9"
    assert event.username == "alice"
    assert event.action_taken == "blocked by firewall"
    assert event.timestamp == datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)


# ---------- Notes and the Phase 2 dataset ----------

def test_analyst_notes_are_ingested() -> None:
    result = ingest_notes("2026-11-01T10:00:00Z analyst saw alice logging in from 203.0.113.5")
    assert len(result.events) == 1
    assert result.events[0].source.source_file == "analyst_notes"


def test_phase2_dataset_ingests_fully() -> None:
    if not SYNTHETIC_CSV.exists():
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    result = ingest_upload("events.csv", SYNTHETIC_CSV.read_bytes(), max_bytes=10 * 1024 * 1024)
    assert result.total_records >= 5000
    assert all(event.timestamp is not None for event in result.events)