"""Upload validation: file type, size, encoding, and safe filenames."""

from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath

ALLOWED_EXTENSIONS = {".csv", ".json", ".txt"}
MAX_FILENAME_LENGTH = 100
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]")


class IngestionError(ValueError):
    """Raised when an upload or its contents cannot be accepted."""


def safe_filename(name: str) -> str:
    """Keep only the base name and replace unsafe characters.

    '../../secret/evil.csv' becomes 'evil.csv'.
    'my logs (1).csv' becomes 'my_logs__1_.csv'.
    """
    base = PurePosixPath(PureWindowsPath(name).name).name
    cleaned = _UNSAFE_CHARS.sub("_", base).strip("._")
    if not cleaned:
        return "upload"
    return cleaned[:MAX_FILENAME_LENGTH]


def validate_upload(filename: str, content: bytes, max_bytes: int) -> str:
    """Check size, type, and encoding. Returns the lowercase extension."""
    if not content:
        raise IngestionError("File is empty.")
    if len(content) > max_bytes:
        raise IngestionError(f"File is {len(content)} bytes; the limit is {max_bytes} bytes.")

    extension = PurePosixPath(safe_filename(filename)).suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise IngestionError(f"Unsupported file type '{extension or 'none'}'. Allowed: {allowed}.")

    try:
        content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IngestionError("File is not valid UTF-8 text.") from exc

    return extension