"""Triage: decides which indicators come from events that deserve analyst attention.

Routine events (severity "info") are not treated as IOC sources. The threshold
is calibrated on the synthetic dataset and must be re-checked on real logs.
"""

from __future__ import annotations

from collections.abc import Iterable

from app.schemas.events import NormalizedEvent
from app.schemas.indicators import Indicator

ATTENTION_SEVERITIES = {"medium", "high", "critical"}


def needs_attention(event: object) -> bool:
    return getattr(event, "severity", "") in ATTENTION_SEVERITIES


def attention_event_ids(events: Iterable[NormalizedEvent]) -> set[str]:
    return {event.event_id for event in events if needs_attention(event)}


def triaged_indicators(indicators: list[Indicator], events: list[NormalizedEvent]) -> list[Indicator]:
    allowed = attention_event_ids(events)
    return [item for item in indicators if item.source_event_id in allowed]