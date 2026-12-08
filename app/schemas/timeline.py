"""Timeline schema. Each entry says whether it is confirmed evidence, an analyst note, or a hypothesis."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

EntryStatus = Literal["CONFIRMED", "ANALYST_OBSERVATION", "HYPOTHESIS"]


class TimelineEntry(BaseModel):
    timestamp: datetime  # always UTC
    description: str
    source_event_id: str | None = None
    category: str
    hostname: str = ""
    username: str = ""
    related_iocs: list[str] = Field(default_factory=list)
    evidence_reference: str = ""
    status: EntryStatus = "CONFIRMED"
    notes: list[str] = Field(default_factory=list)


class TimelineGap(BaseModel):
    start: datetime
    end: datetime
    hours: float


class Timeline(BaseModel):
    # Confirmed events and analyst observations, sorted by time.
    entries: list[TimelineEntry] = Field(default_factory=list)
    # Rule-based patterns. Kept separate so they are never shown as confirmed events.
    hypotheses: list[TimelineEntry] = Field(default_factory=list)
    gaps: list[TimelineGap] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    missing_timestamp_event_ids: list[str] = Field(default_factory=list)