"""Generate synthetic, fictional security incident data for IncidentIQ.

Run from the project root:
    python scripts/generate_synthetic_data.py

Only the Python standard library is used, so no pip install is needed.
Output is deterministic (fixed SEED): every run produces identical files.

Safety notes:
- IPs come from RFC 5737 documentation ranges (never routable on the internet).
- Domains use the reserved .invalid TLD (RFC 2606).
- Hashes are SHA-256 digests of labels invented here, not real malware hashes.
- Users and hosts are invented names.
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = PROJECT_ROOT / "data" / "synthetic"

SEED = 42
MIN_TOTAL_EVENTS = 5000
CASES_PER_SCENARIO = 2
BACKGROUND_EVENTS_PER_CASE = 320
BASE_TIME = datetime(2026, 11, 1, tzinfo=timezone.utc)

# RFC 5737 documentation address ranges.
ATTACKER_NET = "203.0.113."          # fictional attacker infrastructure
C2_NET = "192.0.2."                  # fictional command-and-control / exfiltration targets
BENIGN_EXTERNAL_NET = "198.51.100."  # ordinary web traffic (decoys that must NOT be flagged)

VPN_GATEWAY_IP = "10.10.0.1"
RESOLVER_IP = "10.10.0.5"
DC_HOST = "SRV-SYN-DC01"
FILE_SERVER = "SRV-SYN-FILE01"
FILE_SHARE = r"\\SRV-SYN-FILE01\finance_restricted"

HOSTS = [f"WS-SYN-{i:03d}" for i in range(1, 41)] + [
    DC_HOST, FILE_SERVER, "SRV-SYN-WEB01", "SRV-SYN-DB01", "SRV-SYN-MAIL01",
]
USERS = [f"synuser{i:03d}" for i in range(1, 61)] + ["svc-syn-backup", "adm-syn-01"]
WORKSTATIONS = HOSTS[:40]
VICTIM_USERS = USERS[:60]

SCENARIOS = [
    "brute_force",
    "suspicious_login",
    "malware_detection",
    "privilege_escalation",
    "suspicious_powershell",
    "unauthorized_access",
    "suspicious_outbound",
    "data_exfiltration",
]

CLASSIFICATION = {
    "brute_force": "Brute Force",
    "suspicious_login": "Unauthorized Access",
    "malware_detection": "Malware",
    "privilege_escalation": "Privilege Escalation",
    "suspicious_powershell": "Malware",
    "unauthorized_access": "Unauthorized Access",
    "suspicious_outbound": "Suspicious Network Activity",
    "data_exfiltration": "Possible Data Exfiltration",
}

# (event_type, description, severity, action_taken, source_system)
BENIGN_TEMPLATES = [
    ("authentication_success", "Successful interactive logon", "low", "allowed", "windows_security"),
    ("authentication_failure", "Mistyped password on logon", "low", "logged", "windows_security"),
    ("process_start", "Process started: outlook.exe", "info", "allowed", "edr"),
    ("process_start", "Process started: chrome.exe", "info", "allowed", "edr"),
    ("file_access", "Opened document from shared drive", "info", "allowed", "windows_security"),
    ("web_request", "HTTPS request to public website", "info", "allowed", "proxy"),
    ("dns_query", "DNS lookup for internal service name", "info", "allowed", "firewall"),
]

EVENT_FIELDS = [
    "event_id",
    "timestamp",
    "event_type",
    "source_ip",
    "destination_ip",
    "username",
    "hostname",
    "event_description",
    "severity",
    "action_taken",
    "file_hash",
    "source_system",
]


def host_ip(hostname: str) -> str:
    """Fixed fake internal address for each host (RFC 1918 private range)."""
    index = HOSTS.index(hostname)
    return f"10.10.{index // 50}.{index % 50 + 10}"


def fake_hash(label: str) -> str:
    """SHA-256 of an invented label. Clearly synthetic by construction."""
    return hashlib.sha256(f"synthetic:{label}".encode("utf-8")).hexdigest()


def format_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Event:
    timestamp: datetime
    event_type: str
    source_ip: str
    destination_ip: str
    username: str
    hostname: str
    event_description: str
    severity: str
    action_taken: str
    file_hash: str
    source_system: str
    # Internal bookkeeping. Never written to events.csv or events.json.
    is_malicious: bool = False
    case_id: str = ""
    event_id: str = ""


@dataclass
class CaseContext:
    case_id: str
    scenario: str
    start: datetime
    attacker_ip: str
    user: str
    host: str
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)

    def add_ip(self, ip: str) -> str:
        self.ips.append(ip)
        return ip

    def add_domain(self, domain: str) -> str:
        self.domains.append(domain)
        return domain

    def add_hash(self, file_hash: str) -> str:
        self.hashes.append(file_hash)
        return file_hash


def mal(
    ctx: CaseContext,
    seconds: int,
    event_type: str,
    source_ip: str,
    destination_ip: str,
    hostname: str,
    username: str,
    description: str,
    severity: str,
    action: str,
    file_hash: str = "",
    source_system: str = "windows_security",
) -> Event:
    """Create one malicious event at an offset (in seconds) from the case start."""
    return Event(
        timestamp=ctx.start + timedelta(seconds=seconds),
        event_type=event_type,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        hostname=hostname,
        event_description=description,
        severity=severity,
        action_taken=action,
        file_hash=file_hash,
        source_system=source_system,
        is_malicious=True,
        case_id=ctx.case_id,
    )


# ---------- Scenario builders: each returns only malicious events ----------

def brute_force(rng: random.Random, ctx: CaseContext) -> list[Event]:
    attacker = ctx.add_ip(ctx.attacker_ip)
    events: list[Event] = []
    elapsed = 0
    for _ in range(rng.randint(40, 70)):
        elapsed += rng.randint(5, 20)
        events.append(mal(
            ctx, elapsed, "authentication_failure", attacker, host_ip(DC_HOST),
            DC_HOST, ctx.user, "Failed logon attempt from external address",
            "medium", "logged",
        ))
    elapsed += rng.randint(20, 60)
    events.append(mal(
        ctx, elapsed, "authentication_success", attacker, host_ip(DC_HOST),
        DC_HOST, ctx.user, "Successful logon after repeated failures from same external address",
        "high", "allowed",
    ))
    return events


def suspicious_login(rng: random.Random, ctx: CaseContext) -> list[Event]:
    attacker = ctx.add_ip(ctx.attacker_ip)
    events = [mal(
        ctx, 0, "authentication_success", attacker, VPN_GATEWAY_IP,
        ctx.host, ctx.user,
        "VPN logon from external address not seen in this account's history, at unusual hour",
        "high", "allowed", source_system="vpn",
    )]
    for offset in (120, 300, 480):
        events.append(mal(
            ctx, offset, "file_access", host_ip(ctx.host), "",
            ctx.host, ctx.user, "Mailbox folder accessed from new session",
            "medium", "allowed",
        ))
    return events


def malware_detection(rng: random.Random, ctx: CaseContext) -> list[Event]:
    dropper = ctx.add_hash(fake_hash(f"{ctx.case_id}-dropper"))
    payload = ctx.add_hash(fake_hash(f"{ctx.case_id}-payload"))
    src = host_ip(ctx.host)
    return [
        mal(ctx, 0, "malware_detected", src, "", ctx.host, ctx.user,
            "EDR flagged executable as malicious", "high", "quarantined", dropper, "edr"),
        mal(ctx, 90, "process_start", src, "", ctx.host, ctx.user,
            "Process spawned by quarantined executable: updater_helper.exe",
            "high", "blocked", payload, "edr"),
        mal(ctx, 300, "malware_detected", src, "", ctx.host, ctx.user,
            "EDR flagged second payload written to disk", "critical", "quarantined", payload, "edr"),
    ]


def privilege_escalation(rng: random.Random, ctx: CaseContext) -> list[Event]:
    src = host_ip(ctx.host)
    return [
        mal(ctx, 0, "account_modified", src, "", ctx.host, ctx.user,
            "Account added to local Administrators group", "high", "allowed"),
        mal(ctx, 150, "special_privileges_assigned", src, "", ctx.host, ctx.user,
            "Elevated privileges assigned to new logon session", "high", "allowed"),
        mal(ctx, 420, "account_modified", src, host_ip(DC_HOST), DC_HOST, ctx.user,
            "Account added to Domain Admins group by session without prior admin rights",
            "critical", "allowed"),
        mal(ctx, 480, "authentication_success", src, host_ip(DC_HOST), DC_HOST, ctx.user,
            "Domain logon using newly elevated account", "high", "allowed"),
    ]


def suspicious_powershell(rng: random.Random, ctx: CaseContext) -> list[Event]:
    src = host_ip(ctx.host)
    c2 = ctx.add_ip(f"{C2_NET}{rng.randint(2, 250)}")
    return [
        mal(ctx, 0, "process_start", src, "", ctx.host, ctx.user,
            "powershell.exe launched with encoded command argument; decoded content not recorded",
            "high", "allowed", source_system="edr"),
        mal(ctx, 30, "process_start", src, "", ctx.host, ctx.user,
            "powershell.exe spawned by winword.exe", "high", "allowed", source_system="edr"),
        mal(ctx, 75, "network_connection", src, c2, ctx.host, ctx.user,
            "Outbound connection initiated by powershell.exe", "high", "allowed",
            source_system="firewall"),
    ]


def unauthorized_access(rng: random.Random, ctx: CaseContext) -> list[Event]:
    src = host_ip(ctx.host)
    dst = host_ip(FILE_SERVER)
    events: list[Event] = []
    for offset in range(0, 150, 30):
        events.append(mal(ctx, offset, "access_denied", src, dst, FILE_SERVER, ctx.user,
                          f"Access denied to share {FILE_SHARE}", "medium", "denied"))
    events.append(mal(ctx, 180, "access_granted", src, dst, FILE_SERVER, ctx.user,
                      f"Access granted to share {FILE_SHARE} after permission change",
                      "high", "allowed"))
    for offset in (200, 260, 320):
        events.append(mal(ctx, offset, "file_access", src, dst, FILE_SERVER, ctx.user,
                          f"Read files from share {FILE_SHARE}", "high", "allowed"))
    return events


def suspicious_outbound(rng: random.Random, ctx: CaseContext) -> list[Event]:
    src = host_ip(ctx.host)
    c2 = ctx.add_ip(f"{C2_NET}{rng.randint(2, 250)}")
    domain = ctx.add_domain("update-check.example.invalid")
    events = [mal(ctx, 0, "dns_query", src, RESOLVER_IP, ctx.host, ctx.user,
                  f"DNS lookup for {domain}", "medium", "allowed", source_system="firewall")]
    elapsed = 20
    for _ in range(60):
        elapsed += 300 + rng.randint(-5, 5)  # regular interval with small jitter
        events.append(mal(ctx, elapsed, "network_connection", src, c2, ctx.host, ctx.user,
                          "Repeated outbound connection to external address on port 8443 at regular interval",
                          "medium", "allowed", source_system="firewall"))
    return events


def data_exfiltration(rng: random.Random, ctx: CaseContext) -> list[Event]:
    src = host_ip(ctx.host)
    dst = ctx.add_ip(f"{C2_NET}{rng.randint(2, 250)}")
    archive = ctx.add_hash(fake_hash(f"{ctx.case_id}-archive"))
    events = [mal(ctx, 0, "file_access", src, host_ip(FILE_SERVER), FILE_SERVER, ctx.user,
                  "Archive created containing contents of restricted share",
                  "high", "logged", archive)]
    elapsed = 600
    for _ in range(3):
        elapsed += rng.randint(120, 400)
        events.append(mal(ctx, elapsed, "large_outbound_transfer", src, dst, ctx.host, ctx.user,
                          "Outbound transfer of approximately 512 MB to external storage endpoint",
                          "critical", "allowed", archive, "firewall"))
    return events


BUILDERS = {
    "brute_force": brute_force,
    "suspicious_login": suspicious_login,
    "malware_detection": malware_detection,
    "privilege_escalation": privilege_escalation,
    "suspicious_powershell": suspicious_powershell,
    "unauthorized_access": unauthorized_access,
    "suspicious_outbound": suspicious_outbound,
    "data_exfiltration": data_exfiltration,
}


def make_background(rng: random.Random, anchor: datetime, count: int) -> list[Event]:
    """Ordinary, benign activity around a case. Includes decoys that must not be flagged."""
    events: list[Event] = []
    for _ in range(count):
        event_type, description, severity, action, source_system = rng.choice(BENIGN_TEMPLATES)
        host = rng.choice(HOSTS)
        if event_type == "web_request":
            destination = f"{BENIGN_EXTERNAL_NET}{rng.randint(1, 254)}"
        elif event_type == "dns_query":
            destination = RESOLVER_IP
        else:
            destination = ""
        events.append(Event(
            timestamp=anchor + timedelta(minutes=rng.randint(-1440, 1440)),
            event_type=event_type,
            source_ip=host_ip(host),
            destination_ip=destination,
            username=rng.choice(USERS),
            hostname=host,
            event_description=description,
            severity=severity,
            action_taken=action,
            file_hash="",
            source_system=source_system,
        ))
    return events


def build_cases(rng: random.Random) -> list[tuple[CaseContext, list[Event]]]:
    cases: list[tuple[CaseContext, list[Event]]] = []
    number = 0
    for scenario in SCENARIOS:
        for _ in range(CASES_PER_SCENARIO):
            number += 1
            ctx = CaseContext(
                case_id=f"INC-{number:03d}",
                scenario=scenario,
                start=BASE_TIME + timedelta(
                    days=rng.randint(0, 25),
                    hours=rng.randint(0, 23),
                    minutes=rng.randint(0, 59),
                ),
                attacker_ip=f"{ATTACKER_NET}{rng.randint(2, 250)}",
                user=rng.choice(VICTIM_USERS),
                host=rng.choice(WORKSTATIONS),
            )
            attack_events = BUILDERS[scenario](rng, ctx)
            background = make_background(rng, ctx.start, BACKGROUND_EVENTS_PER_CASE)
            cases.append((ctx, attack_events + background))
    return cases


def event_row(event: Event) -> dict[str, str]:
    return {
        "event_id": event.event_id,
        "timestamp": format_ts(event.timestamp),
        "event_type": event.event_type,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "hostname": event.hostname,
        "event_description": event.event_description,
        "severity": event.severity,
        "action_taken": event.action_taken,
        "file_hash": event.file_hash,
        "source_system": event.source_system,
    }


def build_ground_truth(ctx: CaseContext, events: list[Event]) -> dict:
    malicious = [e for e in events if e.case_id == ctx.case_id and e.is_malicious]
    return {
        "case_id": ctx.case_id,
        "scenario": ctx.scenario,
        "expected_classification": CLASSIFICATION[ctx.scenario],
        "victim_user": ctx.user,
        "victim_host": ctx.host,
        "malicious_event_ids": [e.event_id for e in malicious],
        "first_malicious_timestamp": format_ts(min(e.timestamp for e in malicious)),
        "last_malicious_timestamp": format_ts(max(e.timestamp for e in malicious)),
        "expected_external_ips": sorted(set(ctx.ips)),
        "expected_domains": sorted(set(ctx.domains)),
        "expected_file_hashes": sorted(set(ctx.hashes)),
        "benign_internal_ips": [RESOLVER_IP],
    }


def write_outputs(events: list[Event], ground_truth: list[dict]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = [event_row(e) for e in events]

    with (OUTPUT_DIR / "events.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=EVENT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    (OUTPUT_DIR / "events.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    (OUTPUT_DIR / "ground_truth.json").write_text(
        json.dumps(ground_truth, indent=2), encoding="utf-8"
    )


def main() -> None:
    rng = random.Random(SEED)
    cases = build_cases(rng)

    events = [event for _, case_events in cases for event in case_events]
    events.sort(key=lambda e: e.timestamp)
    for number, event in enumerate(events, start=1):
        event.event_id = f"EVT-{number:06d}"

    if len(events) < MIN_TOTAL_EVENTS:
        raise RuntimeError(
            f"Only {len(events)} events generated; expected at least {MIN_TOTAL_EVENTS}."
        )

    ground_truth = [build_ground_truth(ctx, events) for ctx, _ in cases]
    write_outputs(events, ground_truth)

    malicious_total = sum(1 for e in events if e.is_malicious)
    print(f"Generated {len(events)} events ({malicious_total} malicious) across {len(cases)} cases.")
    print(f"Written to {OUTPUT_DIR}")


if __name__ == "__main__":
    main()