"""Parsers turn raw CSV, JSON and TXT text into raw records.

Parsers do not clean values. That job belongs to the normalizer.
Every record keeps its position in the file, so it can be traced back.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any

from app.ingestion.validation import IngestionError

KEY_VALUE_PATTERN = re.compile(r'([A-Za-z_][\w.-]*)=("([^"]*)"|\S+)')
LEADING_TIMESTAMP_PATTERN = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


@dataclass
class RawRecord:
    """One record as it appeared in the file. Values are kept as read."""

    record_number: int  # CSV/TXT: line number. JSON: position in the list.
    values: dict[str, Any] = field(default_factory=dict)
    parse_error: str | None = None


def parse_csv(text: str) -> list[RawRecord]:
    reader = csv.reader(io.StringIO(text))
    try:
        header = [name.strip() for name in next(reader)]
    except StopIteration as exc:
        raise IngestionError("CSV file has no header row.") from exc

    records: list[RawRecord] = []
    for line_number, row in enumerate(reader, start=2):  # line 1 is the header
        if not any(cell.strip() for cell in row):
            continue  # skip blank lines
        if len(row) != len(header):
            records.append(RawRecord(
                line_number,
                {"_raw_row": row},
                f"expected {len(header)} columns, got {len(row)}",
            ))
        else:
            records.append(RawRecord(line_number, dict(zip(header, row))))
    return records


def parse_json(text: str) -> list[RawRecord]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IngestionError(f"Invalid JSON at line {exc.lineno}: {exc.msg}") from exc

    if isinstance(data, dict) and isinstance(data.get("events"), list):
        items = data["events"]
    elif isinstance(data, list):
        items = data
    else:
        raise IngestionError('JSON must be a list of objects, or an object with an "events" list.')

    records: list[RawRecord] = []
    for position, item in enumerate(items, start=1):
        if isinstance(item, dict):
            records.append(RawRecord(position, item))
        else:
            records.append(RawRecord(position, {"_raw_value": item}, "record is not a JSON object"))
    return records


def parse_txt(text: str) -> list[RawRecord]:
    """Each non-empty line is one record.

    key=value pairs and a leading timestamp are extracted when present.
    """
    records: list[RawRecord] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        values: dict[str, Any] = {"message": stripped}
        for match in KEY_VALUE_PATTERN.finditer(stripped):
            key = match.group(1)
            values[key] = match.group(3) if match.group(3) is not None else match.group(2)
        stamp = LEADING_TIMESTAMP_PATTERN.match(stripped)
        if stamp and "timestamp" not in values:
            values["timestamp"] = stamp.group(1)
        records.append(RawRecord(line_number, values))
    return records