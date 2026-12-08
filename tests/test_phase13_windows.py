"""Phase 13 tests: Windows event CSV conversion and its path through the existing pipeline."""

from __future__ import annotations

import csv
import io

from app.dashboard.services import analyse_upload
from app.ingestion.pipeline import ingest_upload
from app.ingestion.windows_adapter import convert_windows_csv

MAX_BYTES = 10 * 1024 * 1024
WINDOWS_SAMPLE = (
    '"TimeCreated","Id","LevelDisplayName","ProviderName","Message"\n'
    '"08-12-2026 11:29:25","6062","Warning","Netwtw14","6062 - Lso was triggered"\n'
    '"08-12-2026 11:29:23","4625","Error","Microsoft-Windows-Security-Auditing","4625 - An account failed to log on"\n'
).encode("utf-8")


def _rows(content: bytes) -> list[dict]:
    return list(csv.DictReader(io.StringIO(content.decode("utf-8"))))


def test_local_time_is_converted_to_utc() -> None:
    rows = _rows(convert_windows_csv(WINDOWS_SAMPLE, utc_offset_minutes=330))
    assert rows[0]["timestamp"] == "2026-12-08T05:59:25+00:00"


def test_us_time_format_is_supported() -> None:
    us = '"TimeCreated","Id","LevelDisplayName","ProviderName","Message"\n"12/08/2026 11:29:25 AM","6062","Warning","X","m"\n'
    rows = _rows(convert_windows_csv(us.encode("utf-8"), utc_offset_minutes=0))
    assert rows[0]["timestamp"] == "2026-12-08T11:29:25+00:00"


def test_levels_map_to_severity() -> None:
    rows = _rows(convert_windows_csv(WINDOWS_SAMPLE))
    assert rows[0]["severity"] == "medium"
    assert rows[1]["severity"] == "high"


def test_known_ids_get_event_types() -> None:
    rows = _rows(convert_windows_csv(WINDOWS_SAMPLE))
    assert rows[0]["event_type"] == "windows_event"
    assert rows[1]["event_type"] == "authentication_failure"


def test_converted_file_passes_ingestion() -> None:
    converted = convert_windows_csv(WINDOWS_SAMPLE)
    events = ingest_upload("windows.csv", converted, MAX_BYTES).events
    assert len(events) == 2
    assert all(event.timestamp is not None for event in events)


def test_converted_file_runs_the_full_analysis() -> None:
    converted = convert_windows_csv(WINDOWS_SAMPLE)
    outcome = analyse_upload("windows.csv", converted, MAX_BYTES)
    assert outcome.analysis is not None
    assert outcome.analysis.report is not None


def test_placeholder_hostname_is_not_reported_as_ioc() -> None:
    converted = convert_windows_csv(WINDOWS_SAMPLE)
    analysis = analyse_upload("windows.csv", converted, MAX_BYTES).analysis
    assert all(item.indicator_type != "hostname" for item in analysis.indicators)


def test_hostname_is_not_reported_as_ioc() -> None:
    text = (
        "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash\n"
        "EVT-1,2026-11-01T08:00:00Z,logon,,,alice,WS-1,Normal logon,\n"
    ).encode("utf-8")
    analysis = analyse_upload("sample.csv", text, MAX_BYTES).analysis
    assert all(item.indicator_type != "hostname" for item in analysis.indicators)