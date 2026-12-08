"""Upload checks. They collect every problem at once, so the user can fix them in one pass."""

from __future__ import annotations

import csv
import io
import json
from pathlib import PurePosixPath

from app.ingestion.validation import ALLOWED_EXTENSIONS
from app.validation.models import CheckResult, Problem

TIMESTAMP_COLUMNS = {"timestamp", "time", "event_time", "datetime", "date"}


def check_upload(filename: str, content: bytes, max_bytes: int) -> CheckResult:
    problems: list[Problem] = []

    if not content:
        problems.append(Problem(code="EMPTY_FILE", message="The file is empty."))
        return CheckResult(problems=problems)

    if len(content) > max_bytes:
        problems.append(Problem(
            code="FILE_TOO_LARGE",
            message=f"File is {len(content)} bytes; the limit is {max_bytes} bytes.",
        ))

    ext = PurePosixPath(filename.replace("\\", "/")).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        problems.append(Problem(
            code="UNSUPPORTED_EXTENSION",
            message=f"'{ext or 'no extension'}' is not supported. Use .csv, .json or .txt.",
        ))

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        problems.append(Problem(code="NOT_UTF8", message="The file is not valid UTF-8 text."))
        return CheckResult(problems=problems)

    if ext == ".json":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            problems.append(Problem(
                code="INVALID_JSON",
                message=f"JSON is invalid at line {exc.lineno}, column {exc.colno}.",
            ))
    elif ext == ".csv":
        header = next(csv.reader(io.StringIO(text)), [])
        if not any(column.strip() for column in header):
            problems.append(Problem(code="EMPTY_CSV", message="The CSV has no header row."))
        elif not {column.strip().lower() for column in header} & TIMESTAMP_COLUMNS:
            problems.append(Problem(
                code="MISSING_TIMESTAMP_COLUMN",
                message="No timestamp column was found. Events will have no time.",
                level="WARNING",
            ))
    elif ext == ".txt" and not text.strip():
        problems.append(Problem(code="EMPTY_TEXT", message="The text file has no content."))

    return CheckResult(problems=problems)