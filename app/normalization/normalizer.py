"""Normalization turns raw records into the NormalizedEvent schema.

- Standardizes field names (for example "src_ip" becomes "source_ip").
- Converts timestamps to UTC and flags missing or invalid ones.
- Marks duplicates. It keeps them, so no evidence is silently dropped.
- Keeps malformed records, flagged, instead of discarding them.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.parsing.parsers import RawRecord
from app.schemas.events import NormalizedEvent, SourceRef

FIELD_ALIASES: dict[str, str] = {
    "time": "timestamp",
    "@timestamp": "timestamp",
    "ts": "timestamp",
    "date": "timestamp",
    "type": "event_type",
    "category": "event_type",
    "src_ip": "source_ip",
    "srcip": "source_ip",
    "dst_ip": "destination_ip",
    "dstip": "destination_ip",
    "dest_ip": "destination_ip",
    "user": "username",
    "account": "username",
    "host": "hostname",
    "computer": "hostname",
    "message": "event_description",
    "description": "event_description",
    "level": "severity",
    "result": "action_taken",
    "action": "action_taken",
    "md5": "file_hash",
    "sha1": "file_hash",
    "sha256": "file_hash",
    "hash": "file_hash",
    "system": "source_system",
    "log_source": "source_system",
    "id": "event_id",
    "record_id": "event_id",
}


def to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value).strip()


def standardize_keys(values: dict[str, Any]) -> dict[str, str]:
    """Rename fields to standard names and convert values to text.

    If two source fields map to the same name, the first non-empty value wins.
    """
    standard: dict[str, str] = {}
    for key, value in values.items():
        name = str(key).strip().lower().replace(" ", "_")
        name = FIELD_ALIASES.get(name, name)
        if not standard.get(name):
            standard[name] = to_text(value)
    return standard


def normalize_timestamp(raw: str) -> tuple[datetime | None, str | None]:
    """Return (UTC datetime, issue). The issue is None when the value is clean."""
    if not raw:
        return None, "missing_timestamp"
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None, "invalid_timestamp"
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc), "naive_timestamp_assumed_utc"
    return parsed.astimezone(timezone.utc), None


def normalize_records(records: list[RawRecord], source_file: str) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    first_seen: dict[tuple[str, ...], str] = {}

    for record in records:
        source = SourceRef(
            source_file=source_file,
            record_number=record.record_number,
            raw_record=json.loads(json.dumps(record.values, default=str)),
        )
        fallback_id = f"{source_file}:{record.record_number}"

        if record.parse_error:
            events.append(NormalizedEvent(
                event_id=fallback_id,
                source=source,
                issues=[f"malformed_record: {record.parse_error}"],
            ))
            continue

        fields = standardize_keys(record.values)
        timestamp, timestamp_issue = normalize_timestamp(fields.get("timestamp", ""))
        event = NormalizedEvent(
            event_id=fields.get("event_id") or fallback_id,
            timestamp=timestamp,
            event_type=fields.get("event_type") or "unknown",
            source_ip=fields.get("source_ip", ""),
            destination_ip=fields.get("destination_ip", ""),
            username=fields.get("username", ""),
            hostname=fields.get("hostname", ""),
            event_description=fields.get("event_description", ""),
            severity=fields.get("severity") or "info",
            action_taken=fields.get("action_taken", ""),
            file_hash=fields.get("file_hash", ""),
            source_system=fields.get("source_system", ""),
            source=source,
            issues=[timestamp_issue] if timestamp_issue else [],
        )

        key = (
            timestamp.isoformat() if timestamp else "",
            event.event_type,
            event.source_ip,
            event.destination_ip,
            event.username,
            event.hostname,
            event.event_description,
            event.file_hash,
        )
        if key in first_seen:
            event.duplicate_of = first_seen[key]
            event.issues.append("duplicate_of_earlier_event")
        else:
            first_seen[key] = event.event_id

        events.append(event)
    return events