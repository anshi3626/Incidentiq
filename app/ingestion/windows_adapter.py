"""Converts Windows Event CSV exports (Get-WinEvent | Export-Csv) into the IncidentIQ CSV format.

Windows writes local time with no timezone, so the UTC offset must be given.
India (IST) is +330 minutes.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

CANONICAL_HEADER = [
    "event_id", "timestamp", "event_type", "source_ip", "destination_ip",
    "username", "hostname", "event_description", "file_hash",
    "severity", "action_taken", "source_system",
]
TIME_FORMATS = ["%d-%m-%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"]
SEVERITY_BY_LEVEL = {
    "Critical": "critical",
    "Error": "high",
    "Warning": "medium",
    "Information": "info",
    "Verbose": "info",
}
EVENT_TYPE_BY_ID = {
    "4624": "authentication_success",
    "4625": "authentication_failure",
    "4672": "special_privileges_assigned",
    "4720": "account_modified",
    "4732": "account_modified",
}


def _parse_time(text: str, utc_offset_minutes: int) -> str:
    text = text.strip()
    for fmt in TIME_FORMATS:
        try:
            local = datetime.strptime(text, fmt)
        except ValueError:
            continue
        local = local.replace(tzinfo=timezone(timedelta(minutes=utc_offset_minutes)))
        return local.astimezone(timezone.utc).isoformat()
    return ""  # empty timestamp is flagged later by the normalizer


def convert_windows_csv(content: bytes, utc_offset_minutes: int = 330, hostname: str = "") -> bytes:
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig")))
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CANONICAL_HEADER)
    writer.writeheader()

    for number, row in enumerate(reader, start=1):
        event_id = (row.get("Id") or "").strip()
        level = (row.get("LevelDisplayName") or "").strip()
        provider = (row.get("ProviderName") or "").strip()
        message = " ".join((row.get("Message") or "").split())
        writer.writerow({
            "event_id": f"WIN-{number:06d}",
            "timestamp": _parse_time(row.get("TimeCreated") or "", utc_offset_minutes),
            "event_type": EVENT_TYPE_BY_ID.get(event_id, "windows_event"),
            "source_ip": "",
            "destination_ip": "",
            "username": "",
            "hostname": hostname,
            "event_description": message,
            "file_hash": "",
            "severity": SEVERITY_BY_LEVEL.get(level, "info"),
            "action_taken": "logged",
            "source_system": f"windows:{provider}",
        })
    return out.getvalue().encode("utf-8")