"""Common internal event schema (Pydantic).

Every normalized event keeps a link to its original source record,
so each report claim can be traced back to evidence.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class SourceRef(BaseModel):
    """Points back to the original evidence."""

    source_file: str
    record_number: int = Field(ge=1, description="Line number (CSV/TXT) or list position (JSON)")
    raw_record: dict[str, Any] = Field(default_factory=dict)


class NormalizedEvent(BaseModel):
    event_id: str
    timestamp: datetime | None = None  # always UTC when present
    event_type: str = "unknown"
    source_ip: str = ""
    destination_ip: str = ""
    username: str = ""
    hostname: str = ""
    event_description: str = ""
    severity: str = "info"
    action_taken: str = ""
    file_hash: str = ""
    source_system: str = ""
    source: SourceRef
    duplicate_of: str | None = None
    issues: list[str] = Field(default_factory=list)