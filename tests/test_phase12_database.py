"""Phase 12 tests: saving cases, listing them, and searching by IOC."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.dashboard.services import SAMPLE_PATH, analyse_upload
from app.db.models import CaseIOC
from app.db.repository import find_cases_with_ioc, list_cases, save_case
from app.db.session import make_engine, make_session_factory

MAX_BYTES = 10 * 1024 * 1024
HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"

BRUTE_ROWS = [
    f"EVT-{i},2026-11-01T08:{i:02d}:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"
    for i in range(1, 13)
]


@pytest.fixture
def session_factory(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    return make_session_factory(engine)


def _brute_analysis():
    text = HEADER + "\n" + "\n".join(BRUTE_ROWS) + "\n"
    return analyse_upload("sample.csv", text.encode("utf-8"), MAX_BYTES).analysis


def test_save_case_stores_summary(session_factory) -> None:
    with session_factory() as session:
        case = save_case(session, "brute test", _brute_analysis())
        assert case.total_events == 12
        assert case.severity == "MEDIUM"
        assert case.report_checks_passed is True
        assert case.report_json.startswith("{")


def test_list_cases_returns_newest_first(session_factory) -> None:
    with session_factory() as session:
        save_case(session, "first", _brute_analysis())
        save_case(session, "second", _brute_analysis())
        assert [c.name for c in list_cases(session)] == ["second", "first"]


def test_ioc_search_finds_the_case(session_factory) -> None:
    with session_factory() as session:
        save_case(session, "brute test", _brute_analysis())
        found = find_cases_with_ioc(session, "203.0.113.5")
        assert [c.name for c in found] == ["brute test"]


def test_unknown_ioc_finds_nothing(session_factory) -> None:
    with session_factory() as session:
        save_case(session, "brute test", _brute_analysis())
        assert find_cases_with_ioc(session, "198.18.0.1") == []


def test_iocs_are_not_duplicated(session_factory) -> None:
    with session_factory() as session:
        case = save_case(session, "brute test", _brute_analysis())
        stored = session.scalar(select(func.count()).select_from(CaseIOC).where(CaseIOC.case_id == case.id))
        unique = len({(c.indicator_type, c.value) for c in case.iocs})
        assert stored == unique


def test_phase2_sample_is_saved(session_factory) -> None:
    if not SAMPLE_PATH.exists():
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    analysis = analyse_upload("events.csv", SAMPLE_PATH.read_bytes(), MAX_BYTES).analysis
    with session_factory() as session:
        case = save_case(session, "synthetic sample", analysis)
        assert case.total_events >= 5000
        assert case.severity == "HIGH"