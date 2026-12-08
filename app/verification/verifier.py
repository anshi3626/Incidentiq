"""Deterministic IOC verification.

A claimed indicator is VERIFIED only when its value appears in the original
evidence (the raw source record) as a whole token. No AI, no network calls.

Statuses:
- VERIFIED: found in the cited original record.
- NOT_FOUND: not present in the evidence, or the cited event does not exist.
- INVALID_FORMAT: the value does not match its indicator type.
- NEEDS_REVIEW: ambiguous. The value is in a different record than the one
  cited, or it appears in several records and no source event was given.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from app.ioc.extractor import Candidate, extract_candidates, is_internal_ip
from app.schemas.events import NormalizedEvent
from app.schemas.indicators import Indicator, IndicatorType

STATUSES = ("VERIFIED", "NOT_FOUND", "INVALID_FORMAT", "NEEDS_REVIEW")
HEX_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
HEX_FORMAT = re.compile(r"[a-f0-9]+")
DOMAIN_FORMAT = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
HOSTNAME_FORMAT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
USERNAME_FORMAT = re.compile(r"[a-z0-9._@\\-]{1,64}")
URL_FORMAT = re.compile(r"https?://\S+", re.IGNORECASE)


def format_problem(value: str, indicator_type: IndicatorType) -> str | None:
    """Return a problem description, or None when the value fits its type."""
    if indicator_type == "ipv4":
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return "not a valid IPv4 address"
        return None
    if indicator_type in HEX_LENGTHS:
        expected = HEX_LENGTHS[indicator_type]
        if len(value) != expected or not HEX_FORMAT.fullmatch(value):
            return f"not a valid {indicator_type}: expected {expected} hex characters"
        return None
    patterns = {
        "domain": DOMAIN_FORMAT,
        "url": URL_FORMAT,
        "hostname": HOSTNAME_FORMAT,
        "username": USERNAME_FORMAT,
    }
    pattern = patterns.get(indicator_type)
    if pattern is None or not pattern.fullmatch(value):
        return f"not a valid {indicator_type}"
    return None


@dataclass(frozen=True)
class EvidenceRecord:
    event_id: str
    source_file: str
    record_number: int
    haystack: str  # lowercase text of every value in the original record


class EvidenceIndex:
    """Searchable copy of the original evidence, built once per run."""

    def __init__(self, events: Iterable[NormalizedEvent]) -> None:
        self.records: dict[str, EvidenceRecord] = {}
        for event in events:
            text = " \n ".join(str(value) for value in event.source.raw_record.values()).lower()
            self.records[event.event_id] = EvidenceRecord(
                event_id=event.event_id,
                source_file=event.source.source_file,
                record_number=event.source.record_number,
                haystack=text,
            )

    def find(self, pattern: re.Pattern[str]) -> list[str]:
        """Return the IDs of every original record that contains the pattern."""
        return [rid for rid, record in self.records.items() if pattern.search(record.haystack)]


def _boundary_pattern(needle: str) -> re.Pattern[str]:
    """Match only as a whole token, so 203.0.113.5 does not match inside 203.0.113.50."""
    return re.compile(r"(?<![\w.-])" + re.escape(needle) + r"(?![\w-])")


def _found(value: str, indicator_type: IndicatorType, record: EvidenceRecord, internal: bool) -> Indicator:
    return Indicator(
        value=value,
        indicator_type=indicator_type,
        source_event_id=record.event_id,
        source_file=record.source_file,
        status="VERIFIED",
        evidence_reference=f"{record.source_file}, record {record.record_number} (event {record.event_id})",
        is_internal=internal,
    )


def _missing(
    value: str,
    indicator_type: IndicatorType,
    status: str,
    notes: list[str],
    source_event_id: str | None = None,
    internal: bool = False,
) -> Indicator:
    return Indicator(
        value=value,
        indicator_type=indicator_type,
        source_event_id=source_event_id,
        status=status,
        is_internal=internal,
        notes=notes,
    )


def verify_claim(
    index: EvidenceIndex,
    value: str,
    indicator_type: IndicatorType,
    source_event_id: str | None = None,
) -> Indicator:
    """Check one claimed indicator against the original evidence. Never guesses."""
    cleaned = value.strip() if indicator_type == "url" else value.strip().lower()
    internal = indicator_type == "ipv4" and is_internal_ip(cleaned)

    problem = format_problem(cleaned, indicator_type)
    if problem:
        return _missing(cleaned, indicator_type, "INVALID_FORMAT", [problem], source_event_id, internal)

    needle = _boundary_pattern(cleaned.lower())

    if source_event_id is not None:
        record = index.records.get(source_event_id)
        if record is None:
            return _missing(
                cleaned, indicator_type, "NOT_FOUND",
                ["cited source event is not in the evidence"], source_event_id, internal,
            )
        if needle.search(record.haystack):
            return _found(cleaned, indicator_type, record, internal)
        elsewhere = index.find(needle)
        if elsewhere:
            return _missing(
                cleaned, indicator_type, "NEEDS_REVIEW",
                [f"not in the cited record; found in: {', '.join(elsewhere[:5])}"],
                source_event_id, internal,
            )
        return _missing(
            cleaned, indicator_type, "NOT_FOUND",
            ["value is not present in any original record"], source_event_id, internal,
        )

    hits = index.find(needle)
    if not hits:
        return _missing(
            cleaned, indicator_type, "NOT_FOUND",
            ["value is not present in any original record"], None, internal,
        )
    if len(hits) == 1:
        return _found(cleaned, indicator_type, index.records[hits[0]], internal)
    return _missing(
        cleaned, indicator_type, "NEEDS_REVIEW",
        [f"ambiguous: found in {len(hits)} records; cite the source event"], None, internal,
    )


def verify_candidates(index: EvidenceIndex, candidates: Iterable[Candidate]) -> list[Indicator]:
    results: list[Indicator] = []
    for candidate in candidates:
        indicator = verify_claim(index, candidate.value, candidate.indicator_type, candidate.source_event_id)
        indicator.notes.append(f"extracted from {candidate.origin}")
        results.append(indicator)
    return results


def extract_and_verify(events: list[NormalizedEvent]) -> list[Indicator]:
    """Full Phase 4 run: extract candidates from every event, then verify each one."""
    index = EvidenceIndex(events)
    results: list[Indicator] = []
    for event in events:
        results.extend(verify_candidates(index, extract_candidates(event)))
    return results


def summarize(indicators: list[Indicator]) -> dict[str, int]:
    counts = Counter(indicator.status for indicator in indicators)
    summary = {status: counts.get(status, 0) for status in STATUSES}
    summary["total"] = len(indicators)
    return summary