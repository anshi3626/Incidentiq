"""IOC schema. Every indicator records where it came from and how it was verified."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

IndicatorType = Literal["ipv4", "domain", "url", "md5", "sha1", "sha256", "username", "hostname"]
VerificationStatus = Literal["VERIFIED", "NOT_FOUND", "INVALID_FORMAT", "NEEDS_REVIEW"]


class Indicator(BaseModel):
    value: str
    indicator_type: IndicatorType
    source_event_id: str | None = None
    source_file: str | None = None
    status: VerificationStatus
    evidence_reference: str = ""
    # Private/internal addresses are context, not automatically malicious.
    is_internal: bool = False
    notes: list[str] = Field(default_factory=list)