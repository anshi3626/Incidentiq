"""Pseudonymization for real-data use.

Usernames, hostnames, and internal IP addresses are replaced with stable tokens
before data is stored or exported. External IPs and hashes are kept, because
they are threat indicators, not personal data. Tokens cannot be reversed without
the PSEUDONYM_KEY from .env.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import Iterable

from dotenv import load_dotenv

from app.ioc.extractor import is_internal_ip
from app.schemas.events import NormalizedEvent
from app.schemas.indicators import Indicator
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline

MIN_KEY_LENGTH = 16


def load_key() -> bytes:
    load_dotenv()
    key = os.getenv("PSEUDONYM_KEY", "")
    if len(key) < MIN_KEY_LENGTH:
        raise ValueError(f"PSEUDONYM_KEY must be set in .env with at least {MIN_KEY_LENGTH} characters.")
    return key.encode("utf-8")


def make_token(prefix: str, value: str, key: bytes) -> str:
    digest = hmac.new(key, value.lower().encode("utf-8"), hashlib.sha256).hexdigest()[:10]
    return f"{prefix}-{digest}"


def pseudonymize_event(event: NormalizedEvent, key: bytes) -> NormalizedEvent:
    updates: dict[str, str] = {}
    description = event.event_description or ""

    if event.username:
        updates["username"] = make_token("user", event.username, key)
        description = description.replace(event.username, updates["username"])

    if event.hostname:
        updates["hostname"] = make_token("host", event.hostname, key)
        description = description.replace(event.hostname, updates["hostname"])

    for field in ("source_ip", "destination_ip"):
        value = getattr(event, field) or ""
        if value and is_internal_ip(value):
            updates[field] = make_token("ip", value, key)
            description = description.replace(value, updates[field])

    updates["event_description"] = description
    return event.model_copy(update=updates)


def build_mapping(timeline: Timeline, indicators: Iterable[Indicator], key: bytes) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for entry in [*timeline.entries, *timeline.hypotheses]:
        if entry.username:
            mapping[entry.username] = make_token("user", entry.username, key)
        if entry.hostname:
            mapping[entry.hostname] = make_token("host", entry.hostname, key)
    for item in indicators:
        if item.indicator_type == "ipv4" and item.is_internal:
            mapping[item.value] = make_token("ip", item.value, key)
        elif item.indicator_type == "username":
            mapping[item.value] = make_token("user", item.value, key)
        elif item.indicator_type == "hostname":
            mapping[item.value] = make_token("host", item.value, key)
    return mapping


def scrub_text(text: str, mapping: dict[str, str]) -> str:
    # Longest names first, so a short name never breaks a longer one.
    for original in sorted(mapping, key=len, reverse=True):
        text = text.replace(original, mapping[original])
    return text


def scrub_indicators(indicators: list[Indicator], mapping: dict[str, str]) -> list[Indicator]:
    return [item.model_copy(update={"value": mapping.get(item.value, item.value)}) for item in indicators]


def scrub_report(report: InvestigationReport, mapping: dict[str, str]) -> InvestigationReport:
    return InvestigationReport.model_validate_json(scrub_text(report.model_dump_json(), mapping))