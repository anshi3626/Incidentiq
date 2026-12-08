"""Phase 4 tests: IOC extraction and deterministic verification."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from app.ingestion.pipeline import ingest_upload
from app.ioc.extractor import extract_candidates, is_internal_ip
from app.verification.verifier import EvidenceIndex, verify_candidates, verify_claim

LIMIT = 10_000
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_DIR = PROJECT_ROOT / "data" / "synthetic"

HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"
SHA256 = hashlib.sha256(b"synthetic-sample").hexdigest()
MD5 = "0" * 31 + "1"

PAIR_ROWS = [
    "EVT-1,2026-11-01T10:00:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,",
    "EVT-2,2026-11-01T10:05:00Z,authentication_failure,203.0.113.50,10.10.0.5,bob,WS-2,Failed logon,",
]


def _events(rows: list[str]):
    text = HEADER + "\n" + "\n".join(rows) + "\n"
    return ingest_upload("sample.csv", text.encode("utf-8"), LIMIT).events


def test_internal_ip_detection() -> None:
    assert is_internal_ip("10.10.0.5")
    assert is_internal_ip("192.168.1.10")
    assert not is_internal_ip("203.0.113.5")  # documentation range, treated as external
    assert not is_internal_ip("8.8.8.8")


def test_structured_fields_become_candidates() -> None:
    row = f"EVT-1,2026-11-01T10:00:00Z,process_start,203.0.113.5,10.10.0.5,alice,WS-1,Process started,{SHA256}"
    candidates = extract_candidates(_events([row])[0])
    pairs = {(c.indicator_type, c.value) for c in candidates}
    assert ("ipv4", "203.0.113.5") in pairs
    assert ("ipv4", "10.10.0.5") in pairs
    assert ("sha256", SHA256) in pairs
    assert ("username", "alice") in pairs
    assert ("hostname", "WS-1") not in pairs


def test_text_candidates_are_extracted_and_filtered() -> None:
    row = (
        "EVT-2,2026-11-01T10:00:00Z,network_connection,10.10.0.20,10.10.0.5,bob,WS-2,"
        f"Contacted update-check.example.invalid at 203.0.113.9 via powershell.exe md5 {MD5},"
    )
    candidates = extract_candidates(_events([row])[0])
    domains = {c.value for c in candidates if c.indicator_type == "domain"}
    pairs = {(c.indicator_type, c.value) for c in candidates}
    assert domains == {"update-check.example.invalid"}  # powershell.exe is a file, not a domain
    assert ("ipv4", "203.0.113.9") in pairs
    assert ("md5", MD5) in pairs


def test_cited_value_is_verified_and_internal_flagged() -> None:
    index = EvidenceIndex(_events(PAIR_ROWS))
    external = verify_claim(index, "203.0.113.5", "ipv4", "EVT-1")
    assert external.status == "VERIFIED"
    assert external.is_internal is False
    assert "EVT-1" in external.evidence_reference

    internal = verify_claim(index, "10.10.0.5", "ipv4", "EVT-1")
    assert internal.status == "VERIFIED"
    assert internal.is_internal is True


def test_partial_ip_is_not_a_match() -> None:
    index = EvidenceIndex(_events(PAIR_ROWS))
    # EVT-2 contains 203.0.113.50, not 203.0.113.5. The real match is in EVT-1.
    result = verify_claim(index, "203.0.113.5", "ipv4", "EVT-2")
    assert result.status == "NEEDS_REVIEW"


def test_unseen_value_is_not_found() -> None:
    index = EvidenceIndex(_events(PAIR_ROWS))
    assert verify_claim(index, "198.51.100.77", "ipv4").status == "NOT_FOUND"


def test_shared_value_without_source_needs_review() -> None:
    index = EvidenceIndex(_events([
        "EVT-A,2026-11-01T10:00:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,",
        "EVT-B,2026-11-01T10:05:00Z,authentication_failure,203.0.113.5,10.10.0.5,bob,WS-2,Failed logon,",
    ]))
    assert verify_claim(index, "203.0.113.5", "ipv4").status == "NEEDS_REVIEW"


def test_invalid_formats_are_rejected() -> None:
    index = EvidenceIndex(_events(PAIR_ROWS))
    assert verify_claim(index, "999.1.1.1", "ipv4").status == "INVALID_FORMAT"
    assert verify_claim(index, "abc123", "sha256").status == "INVALID_FORMAT"


def test_unknown_source_event_is_not_found() -> None:
    index = EvidenceIndex(_events(PAIR_ROWS))
    assert verify_claim(index, "203.0.113.5", "ipv4", "EVT-404").status == "NOT_FOUND"


def test_phase2_ground_truth_matches_extraction() -> None:
    dataset = SYNTHETIC_DIR / "events.csv"
    truth_file = SYNTHETIC_DIR / "ground_truth.json"
    if not dataset.exists() or not truth_file.exists():
        pytest.skip("Run scripts/generate_synthetic_data.py first.")

    events = ingest_upload("events.csv", dataset.read_bytes(), max_bytes=10 * 1024 * 1024).events
    by_id = {event.event_id: event for event in events}
    index = EvidenceIndex(events)

    for case in json.loads(truth_file.read_text(encoding="utf-8")):
        malicious = [by_id[event_id] for event_id in case["malicious_event_ids"]]
        candidates = [c for event in malicious for c in extract_candidates(event)]
        verified = verify_candidates(index, candidates)

        assert all(i.status == "VERIFIED" for i in verified), case["case_id"]

        external_ips = {i.value for i in verified if i.indicator_type == "ipv4" and not i.is_internal}
        domains = {i.value for i in verified if i.indicator_type == "domain"}
        hashes = {i.value for i in verified if i.indicator_type == "sha256"}

        assert external_ips == set(case["expected_external_ips"]), case["case_id"]
        assert domains == set(case["expected_domains"]), case["case_id"]
        assert hashes == set(case["expected_file_hashes"]), case["case_id"]