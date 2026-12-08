"""Evidence pack sent to the investigation provider.

Log text is untrusted. It is cleaned and length-limited here, and the prompt
tells the model to treat it as data only. Events with IOCs or hypothesis links
are selected first, so the limited pack keeps the most useful evidence.
"""

from __future__ import annotations

import re
from collections import Counter

from pydantic import BaseModel, Field

from app.schemas.timeline import Timeline, TimelineEntry

MAX_FIELD_CHARS = 300
MAX_ITEMS = 60

_TAG_RE = re.compile(r"</?\s*(untrusted_evidence|system|instruction)[^>]*>", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text(value: str) -> str:
    cleaned = _CONTROL_RE.sub("", value)
    cleaned = _TAG_RE.sub("[removed-tag]", cleaned)
    cleaned = cleaned.replace("```", "'''")
    return cleaned[:MAX_FIELD_CHARS]


class EvidenceItem(BaseModel):
    event_id: str
    timestamp: str
    category: str
    hostname: str = ""
    username: str = ""
    description: str = ""
    iocs: list[str] = Field(default_factory=list)


class HypothesisItem(BaseModel):
    rule: str
    event_id: str | None = None
    description: str = ""


class EvidencePack(BaseModel):
    total_events: int
    first_seen: str | None = None
    last_seen: str | None = None
    category_counts: dict[str, int] = Field(default_factory=dict)
    gap_count: int = 0
    hypotheses: list[HypothesisItem] = Field(default_factory=list)
    verified_iocs: list[str] = Field(default_factory=list)
    items: list[EvidenceItem] = Field(default_factory=list)
    truncated: bool = False


def _select_entries(timeline: Timeline) -> list[TimelineEntry]:
    hypothesis_ids = {h.source_event_id for h in timeline.hypotheses if h.source_event_id}

    def is_priority(entry: TimelineEntry) -> bool:
        return bool(entry.related_iocs) or entry.source_event_id in hypothesis_ids

    priority = [e for e in timeline.entries if is_priority(e)]
    others = [e for e in timeline.entries if not is_priority(e)]
    chosen = (priority + others)[:MAX_ITEMS]
    return sorted(chosen, key=lambda e: e.timestamp)


def build_pack(timeline: Timeline) -> EvidencePack:
    entries = timeline.entries
    items = [
        EvidenceItem(
            event_id=entry.source_event_id or "",
            timestamp=entry.timestamp.isoformat(),
            category=sanitize_text(entry.category),
            hostname=sanitize_text(entry.hostname),
            username=sanitize_text(entry.username),
            description=sanitize_text(entry.description),
            iocs=[sanitize_text(ioc) for ioc in entry.related_iocs],
        )
        for entry in _select_entries(timeline)
    ]
    hypotheses = [
        HypothesisItem(
            rule=entry.evidence_reference.removeprefix("rule: "),
            event_id=entry.source_event_id,
            description=sanitize_text(entry.description),
        )
        for entry in timeline.hypotheses
    ]
    verified = sorted({ioc for entry in entries for ioc in entry.related_iocs})
    return EvidencePack(
        total_events=len(entries),
        first_seen=entries[0].timestamp.isoformat() if entries else None,
        last_seen=entries[-1].timestamp.isoformat() if entries else None,
        category_counts=dict(Counter(entry.category for entry in entries)),
        gap_count=len(timeline.gaps),
        hypotheses=hypotheses,
        verified_iocs=[sanitize_text(ioc) for ioc in verified],
        items=items,
        truncated=len(entries) > MAX_ITEMS,
    )