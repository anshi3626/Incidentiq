"""Phase 11 tests: metric math, triage rules, and accuracy after triage."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from app.detection.triage import needs_attention, triaged_indicators
from app.evaluation.metrics import evaluate, format_table, load_ground_truth, score
from app.ingestion.pipeline import ingest_upload
from app.verification.verifier import extract_and_verify

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVENTS_PATH = PROJECT_ROOT / "data" / "synthetic" / "events.csv"
TRUTH_PATH = PROJECT_ROOT / "data" / "synthetic" / "ground_truth.json"


def test_score_counts_and_rates() -> None:
    result = score({"a", "b"}, {"b", "c"})
    assert (result.true_positives, result.false_positives, result.false_negatives) == (1, 1, 1)
    assert result.precision == 0.5
    assert result.recall == 0.5


def test_rates_are_zero_when_nothing_found() -> None:
    result = score({"a"}, set())
    assert result.precision == 0.0
    assert result.recall == 0.0


def test_table_has_a_row_per_category() -> None:
    text = format_table({"external_ips": score({"a"}, {"a"})})
    assert "precision" in text
    assert "external_ips" in text


def test_info_events_do_not_need_attention() -> None:
    assert needs_attention(SimpleNamespace(severity="info")) is False


def test_medium_events_need_attention() -> None:
    assert needs_attention(SimpleNamespace(severity="medium")) is True


def test_synthetic_accuracy_is_high_after_triage() -> None:
    if not (EVENTS_PATH.exists() and TRUTH_PATH.exists()):
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    events = ingest_upload("events.csv", EVENTS_PATH.read_bytes(), 50 * 1024 * 1024).events
    triaged = triaged_indicators(extract_and_verify(events), events)
    results = evaluate(load_ground_truth(TRUTH_PATH), triaged)
    for name, result in results.items():
        assert result.recall >= 0.95, f"{name} recall is {result.recall:.2%}"
        assert result.precision >= 0.95, f"{name} precision is {result.precision:.2%}"