"""Measures detection accuracy against a synthetic answer key.

Run from the project root:
    python scripts\\evaluate_accuracy.py                      (default: data\\synthetic)
    python scripts\\evaluate_accuracy.py data\\synthetic_seed7
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.detection.triage import triaged_indicators  # noqa: E402
from app.evaluation.metrics import evaluate, format_table, load_ground_truth  # noqa: E402
from app.ingestion.pipeline import ingest_upload  # noqa: E402
from app.verification.verifier import extract_and_verify  # noqa: E402


def main() -> None:
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "synthetic"
    if not folder.is_absolute():
        folder = ROOT / folder

    events = ingest_upload("events.csv", (folder / "events.csv").read_bytes(), 50 * 1024 * 1024).events
    indicators = extract_and_verify(events)
    truth = load_ground_truth(folder / "ground_truth.json")

    print(f"Dataset: {folder}")
    print()
    print("All IOCs (before triage)")
    print(format_table(evaluate(truth, indicators)))
    print()
    print("After triage (medium, high, critical events only)")
    print(format_table(evaluate(truth, triaged_indicators(indicators, events))))


if __name__ == "__main__":
    main()