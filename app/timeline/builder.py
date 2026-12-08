"""Timeline builder.

Builds a chronological timeline from normalized events and verified IOCs.
Patterns are never turned into confirmed events. They go to `hypotheses`.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta

from app.schemas.events import NormalizedEvent
from app.schemas.indicators import Indicator
from app.schemas.timeline import Timeline, TimelineEntry, TimelineGap

GAP_THRESHOLD = timedelta(hours=12)
FAILURE_BURST_COUNT = 10
FAILURE_BURST_WINDOW = timedelta(minutes=30)
PRIVILEGE_WINDOW = timedelta(hours=1)
MALWARE_FOLLOW_WINDOW = timedelta(minutes=10)
ANALYST_SOURCES = {"analyst_notes"}
PRIVILEGE_EVENT_TYPES = {"account_modified", "special_privileges_assigned"}
PROCESS_EVENT_TYPES = {"process_start", "malware_detected"}
NETWORK_EVENT_TYPES = {"network_connection", "dns_query", "web_request", "large_outbound_transfer"}
FILE_EVENT_TYPES = {"file_access", "access_denied", "access_granted"}


def categorize(event_type: str) -> str:
    if event_type.startswith("authentication"):
        return "Authentication"
    if event_type in PROCESS_EVENT_TYPES:
        return "Process & Malware"
    if event_type in NETWORK_EVENT_TYPES:
        return "Network"
    if event_type in FILE_EVENT_TYPES:
        return "File Access"
    if event_type in PRIVILEGE_EVENT_TYPES:
        return "Account & Privilege"
    return "Other"


def find_gaps(entries: list[TimelineEntry], threshold: timedelta = GAP_THRESHOLD) -> list[TimelineGap]:
    """Report stretches with no evidence longer than the threshold."""
    gaps: list[TimelineGap] = []
    for previous, current in zip(entries, entries[1:]):
        delta = current.timestamp - previous.timestamp
        if delta > threshold:
            gaps.append(TimelineGap(
                start=previous.timestamp,
                end=current.timestamp,
                hours=round(delta.total_seconds() / 3600, 2),
            ))
    return gaps


def _hypothesis(event: NormalizedEvent, description: str, rule: str) -> TimelineEntry:
    return TimelineEntry(
        timestamp=event.timestamp,
        description=description,
        source_event_id=event.event_id,
        category="Hypothesis",
        hostname=event.hostname,
        username=event.username,
        evidence_reference=f"rule: {rule}",
        status="HYPOTHESIS",
        notes=["Rule-based pattern. Not confirmed until an analyst validates it."],
    )


def detect_sequences(events: list[NormalizedEvent]) -> list[TimelineEntry]:
    """Find suspicious patterns. Events must already be sorted by time."""
    hypotheses: list[TimelineEntry] = []

    # Rule 1: burst of failed logons for one account
    failures: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "authentication_failure" and event.username:
            failures[event.username].append(event)
    for username, items in failures.items():
        window: list[NormalizedEvent] = []
        for item in items:
            window.append(item)
            window = [w for w in window if item.timestamp - w.timestamp <= FAILURE_BURST_WINDOW]
            if len(window) >= FAILURE_BURST_COUNT:
                hypotheses.append(_hypothesis(
                    item,
                    f"Possible brute force: {len(window)} failed logons for '{username}' within 30 minutes",
                    "brute_force_burst",
                ))
                break

    # Rule 2: two privilege changes on one account close together
    privilege: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if event.event_type in PRIVILEGE_EVENT_TYPES and event.username:
            privilege[event.username].append(event)
    for username, items in privilege.items():
        for first, second in zip(items, items[1:]):
            if second.timestamp - first.timestamp <= PRIVILEGE_WINDOW:
                hypotheses.append(_hypothesis(
                    second,
                    f"Possible privilege escalation: account '{username}' had two privilege changes within an hour",
                    "privilege_change_burst",
                ))
                break

    # Rule 3: a process starts on a host shortly after malware was detected there
    last_malware: dict[str, NormalizedEvent] = {}
    for event in events:
        if event.event_type == "malware_detected" and event.hostname:
            last_malware[event.hostname] = event
        elif event.event_type == "process_start" and event.hostname in last_malware:
            detection = last_malware[event.hostname]
            if event.timestamp - detection.timestamp <= MALWARE_FOLLOW_WINDOW:
                hypotheses.append(_hypothesis(
                    event,
                    f"Possible malware execution: process started on '{event.hostname}' shortly after a detection",
                    "malware_then_process",
                ))
                del last_malware[event.hostname]

    return hypotheses


def build_timeline(events: list[NormalizedEvent], indicators: Iterable[Indicator] = ()) -> Timeline:
    related: dict[str, list[str]] = defaultdict(list)
    for indicator in indicators:
        if indicator.status == "VERIFIED" and indicator.source_event_id:
            related[indicator.source_event_id].append(f"{indicator.indicator_type}:{indicator.value}")

    timeline = Timeline()
    timeline.missing_timestamp_event_ids = [e.event_id for e in events if e.timestamp is None]
    dated = sorted((e for e in events if e.timestamp is not None), key=lambda e: (e.timestamp, e.event_id))

    # Conflicts: the same event ID appearing with two different timestamps
    first_seen: dict[str, datetime] = {}
    for event in dated:
        known = first_seen.setdefault(event.event_id, event.timestamp)
        if known != event.timestamp:
            timeline.conflicts.append(
                f"{event.event_id}: timestamps {known.isoformat()} and {event.timestamp.isoformat()}"
            )

    for event in dated:
        status = "ANALYST_OBSERVATION" if event.source.source_file in ANALYST_SOURCES else "CONFIRMED"
        timeline.entries.append(TimelineEntry(
            timestamp=event.timestamp,
            description=event.event_description or event.event_type,
            source_event_id=event.event_id,
            category=categorize(event.event_type),
            hostname=event.hostname,
            username=event.username,
            related_iocs=related.get(event.event_id, []),
            evidence_reference=f"{event.source.source_file}, record {event.source.record_number}",
            status=status,
        ))

    timeline.gaps = find_gaps(timeline.entries)
    timeline.hypotheses = detect_sequences(dated)
    return timeline