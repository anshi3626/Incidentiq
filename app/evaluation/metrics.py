"""Accuracy metrics. Compares what the tool found with the synthetic answer key."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from app.schemas.indicators import Indicator

HASH_TYPES = {"md5", "sha1", "sha256"}


@dataclass(frozen=True)
class Scores:
    expected: int
    found: int
    true_positives: int
    false_positives: int
    false_negatives: int

    @property
    def precision(self) -> float:
        return round(self.true_positives / self.found, 4) if self.found else 0.0

    @property
    def recall(self) -> float:
        return round(self.true_positives / self.expected, 4) if self.expected else 0.0


def score(expected: set[str], found: set[str]) -> Scores:
    return Scores(
        expected=len(expected),
        found=len(found),
        true_positives=len(expected & found),
        false_positives=len(found - expected),
        false_negatives=len(expected - found),
    )


def load_ground_truth(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


def expected_sets(cases: list[dict]) -> dict[str, set[str]]:
    def collect(key: str) -> set[str]:
        return {value.lower() for case in cases for value in case[key]}

    return {
        "external_ips": collect("expected_external_ips"),
        "domains": collect("expected_domains"),
        "file_hashes": collect("expected_file_hashes"),
    }


def found_sets(indicators: list[Indicator]) -> dict[str, set[str]]:
    verified = [item for item in indicators if item.status == "VERIFIED"]
    return {
        "external_ips": {
            item.value.lower() for item in verified if item.indicator_type == "ipv4" and not item.is_internal
        },
        "domains": {item.value.lower() for item in verified if item.indicator_type == "domain"},
        "file_hashes": {item.value.lower() for item in verified if item.indicator_type in HASH_TYPES},
    }


def evaluate(cases: list[dict], indicators: list[Indicator]) -> dict[str, Scores]:
    expected = expected_sets(cases)
    found = found_sets(indicators)
    return {name: score(expected[name], found[name]) for name in expected}


def format_table(results: dict[str, Scores]) -> str:
    header = f"{'category':<14}{'expected':>9}{'found':>8}{'TP':>6}{'FP':>6}{'FN':>6}{'precision':>11}{'recall':>9}"
    rows = [header, "-" * len(header)]
    for name, s in results.items():
        rows.append(
            f"{name:<14}{s.expected:>9}{s.found:>8}{s.true_positives:>6}"
            f"{s.false_positives:>6}{s.false_negatives:>6}{s.precision:>11.2%}{s.recall:>9.2%}"
        )
    return "\n".join(rows)