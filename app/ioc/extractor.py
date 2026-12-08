"""IOC extraction: finds candidate indicators in normalized events.

Two sources:
1. Structured fields (source_ip, destination_ip, file_hash, username, hostname).
   The field name already says what the value is, so these are reliable.
2. Free text (event_description). Regex finds candidates here, but free text is
   ambiguous, so the verifier checks every candidate against the evidence.

Extraction never decides that something is malicious.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from app.schemas.events import NormalizedEvent
from app.schemas.indicators import IndicatorType

# Internal (private) ranges. Documentation ranges (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) are deliberately NOT listed. Python's ipaddress module marks them
# as private, but in our synthetic data they stand in for external addresses.
INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)")
DOMAIN_RE = re.compile(
    r"(?<![\w-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])"
)
HASH_RE = re.compile(r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])")

# The regex sees "powershell.exe" as a domain, but ".exe" is a file extension.
NON_DOMAIN_SUFFIXES = {
    "exe", "dll", "bat", "ps1", "vbs", "zip", "docx", "xlsx", "doc", "xls",
    "pdf", "txt", "csv", "json", "log", "py", "sh", "tmp",
}


@dataclass(frozen=True)
class Candidate:
    """A possible IOC. Not verified yet."""

    value: str
    indicator_type: IndicatorType
    source_event_id: str
    source_file: str
    record_number: int
    origin: str  # where it was found, e.g. "field:source_ip" or "text:domain"


def is_internal_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in INTERNAL_NETWORKS)


def classify_hash(value: str) -> IndicatorType:
    """Hash type from its length. Unknown lengths fall back to sha256; the verifier flags the mismatch."""
    return {32: "md5", 40: "sha1", 64: "sha256"}.get(len(value), "sha256")


def extract_candidates(event: NormalizedEvent) -> list[Candidate]:
    found: list[Candidate] = []
    seen: set[tuple[str, str]] = set()

    def add(value: str, indicator_type: IndicatorType, origin: str) -> None:
        key = (indicator_type, value.lower())
        if not value or key in seen:
            return
        seen.add(key)
        found.append(Candidate(
            value=value,
            indicator_type=indicator_type,
            source_event_id=event.event_id,
            source_file=event.source.source_file,
            record_number=event.source.record_number,
            origin=origin,
        ))

    # 1. Structured fields
    if event.source_ip:
        add(event.source_ip, "ipv4", "field:source_ip")
    if event.destination_ip:
        add(event.destination_ip, "ipv4", "field:destination_ip")
    if event.file_hash:
        add(event.file_hash, classify_hash(event.file_hash), "field:file_hash")
    if event.username:
        add(event.username, "username", "field:username")
    if event.hostname:
        pass  # hostname is context only, not an IOC

    # 2. Free text: candidates only, the verifier decides
    text = event.event_description
    for match in URL_RE.finditer(text):
        add(match.group(0).rstrip(".,;:)]"), "url", "text:url")
    for match in IPV4_RE.finditer(text):
        add(match.group(0), "ipv4", "text:ipv4")
    for match in DOMAIN_RE.finditer(text):
        domain = match.group(0)
        if domain.rsplit(".", 1)[-1].lower() in NON_DOMAIN_SUFFIXES:
            continue
        add(domain, "domain", "text:domain")
    for match in HASH_RE.finditer(text):
        add(match.group(0), classify_hash(match.group(0)), "text:hash")

    return found