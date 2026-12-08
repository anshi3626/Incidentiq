"""Ingestion pipeline: takes an upload from raw bytes to normalized events.

Steps: safe filename, validate, decode, parse, normalize, summarize.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field

from app.core.config import get_settings
from app.ingestion.validation import IngestionError, safe_filename, validate_upload
from app.normalization.normalizer import normalize_records
from app.parsing.parsers import parse_csv, parse_json, parse_txt
from app.schemas.events import NormalizedEvent

logger = logging.getLogger("incidentiq.ingestion")

PARSERS = {".csv": parse_csv, ".json": parse_json, ".txt": parse_txt}


@dataclass
class IngestionResult:
    source_file: str
    events: list[NormalizedEvent] = field(default_factory=list)
    issue_counts: dict[str, int] = field(default_factory=dict)

    @property
    def total_records(self) -> int:
        return len(self.events)


def _summarize(source_file: str, events: list[NormalizedEvent]) -> IngestionResult:
    counts: Counter[str] = Counter()
    for event in events:
        for issue in event.issues:
            counts[issue.split(":", 1)[0]] += 1
    result = IngestionResult(source_file=source_file, events=events, issue_counts=dict(counts))
    # Log counts only, never record contents (logs may contain sensitive data).
    logger.info("Ingested %s: %d records, issues=%s", source_file, result.total_records, result.issue_counts)
    return result


def ingest_upload(filename: str, content: bytes, max_bytes: int | None = None) -> IngestionResult:
    limit = max_bytes if max_bytes is not None else get_settings().max_upload_bytes
    clean_name = safe_filename(filename)
    extension = validate_upload(clean_name, content, limit)
    text = content.decode("utf-8-sig")
    raw_records = PARSERS[extension](text)
    events = normalize_records(raw_records, source_file=clean_name)
    return _summarize(clean_name, events)


def ingest_notes(text: str, source_name: str = "analyst_notes", max_bytes: int | None = None) -> IngestionResult:
    limit = max_bytes if max_bytes is not None else get_settings().max_upload_bytes
    if not text.strip():
        raise IngestionError("Notes are empty.")
    if len(text.encode("utf-8")) > limit:
        raise IngestionError(f"Notes exceed the {limit}-byte limit.")
    events = normalize_records(parse_txt(text), source_file=source_name)
    return _summarize(source_name, events)