"""Phase 15 tests: pseudonymization of personal fields, in scrubbing and in saved data."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.dashboard.services import analyse_upload
from app.db.models import Case, CaseIOC
from app.db.repository import save_case
from app.db.session import make_engine, make_session_factory
from app.ingestion.pipeline import ingest_upload
from app.privacy.pseudonymize import build_mapping, load_key, make_token, pseudonymize_event, scrub_text

LIMIT = 10_000
MAX_BYTES = 10 * 1024 * 1024
HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"
KEY = b"test-key-0123456789"

BRUTE_ROWS = [
    f"EVT-{i},2026-11-01T08:{i:02d}:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"
    for i in range(1, 13)
]


def _event(row: str):
    text = HEADER + "\n" + row + "\n"
    return ingest_upload("sample.csv", text.encode("utf-8"), LIMIT).events[0]


def _brute():
    analysis = analyse_upload("sample.csv", (HEADER + "\n" + "\n".join(BRUTE_ROWS) + "\n").encode("utf-8"), MAX_BYTES).analysis
    assert analysis is not None and analysis.report is not None
    return analysis


def test_same_name_gets_same_token_case_insensitive() -> None:
    assert make_token("user", "Alice", KEY) == make_token("user", "alice", KEY)
    assert make_token("user", "alice", KEY) != make_token("user", "bob", KEY)


def test_internal_ip_user_and_host_are_masked_in_an_event() -> None:
    event = _event("EVT-1,2026-11-01T08:00:00Z,logon,10.10.0.5,203.0.113.5,alice,WS-1,alice logged on from WS-1,")
    result = pseudonymize_event(event, KEY)
    assert result.username.startswith("user-") and result.username != "alice"
    assert result.hostname.startswith("host-")
    assert result.source_ip.startswith("ip-")
    assert result.destination_ip == "203.0.113.5"
    assert "alice" not in result.event_description
    assert "WS-1" not in result.event_description


def test_original_event_is_not_changed() -> None:
    event = _event("EVT-1,2026-11-01T08:00:00Z,logon,10.10.0.5,,alice,WS-1,Normal logon,")
    pseudonymize_event(event, KEY)
    assert event.username == "alice"
    assert event.source_ip == "10.10.0.5"


def test_short_key_is_rejected(monkeypatch) -> None:
    monkeypatch.setenv("PSEUDONYM_KEY", "short")
    with pytest.raises(ValueError):
        load_key()


def test_mapping_covers_user_host_and_internal_ip() -> None:
    analysis = _brute()
    mapping = build_mapping(analysis.timeline, analysis.indicators, KEY)
    assert "alice" in mapping
    assert "WS-1" in mapping
    assert "10.10.0.5" in mapping
    assert "203.0.113.5" not in mapping


def test_scrub_text_replaces_names() -> None:
    result = scrub_text("alice on WS-1", {"alice": "user-x", "WS-1": "host-y"})
    assert result == "user-x on host-y"


def test_saved_case_has_no_raw_names(tmp_path) -> None:
    engine = make_engine(f"sqlite:///{(tmp_path / 'privacy.db').as_posix()}")
    factory = make_session_factory(engine)
    with factory() as session:
        save_case(session, "brute test", _brute(), key=KEY)
        values = session.scalars(select(CaseIOC.value)).all()
        case = session.scalars(select(Case)).one()
    assert not any(value in ("alice", "WS-1", "10.10.0.5") for value in values)
    assert "alice" not in case.report_json
    assert "WS-1" not in case.report_json


def test_masked_view_hides_names() -> None:
    from app.privacy.masking import mask_analysis

    analysis = _brute()
    masked = mask_analysis(analysis, KEY)
    text = " ".join(
        entry.description + entry.username + entry.hostname
        for entry in [*masked.timeline.entries, *masked.timeline.hypotheses]
    )
    assert "alice" not in text
    assert "WS-1" not in text
    assert "alice" not in masked.report.model_dump_json()