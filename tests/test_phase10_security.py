"""Phase 10 security checks: secrets stay out of the repo, and synthetic data stays synthetic."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from app.core.config import get_settings
from app.dashboard.services import SAMPLE_PATH

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_DIRS = {".venv", ".git", "__pycache__", ".pytest_cache", "data", "reports"}
SCANNED_SUFFIXES = {".py", ".md", ".example", ".txt", ".ini", ".toml", ".yml", ".yaml", ".cfg"}
API_KEY_RE = re.compile(r"sk-[A-Za-z0-9_-]{20,}")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
]


def _project_files():
    for path in PROJECT_ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.relative_to(PROJECT_ROOT).parts):
            continue
        yield path


def test_gitignore_excludes_secrets_and_outputs() -> None:
    text = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in [".env", ".venv", "data/uploads", "reports/output"]:
        assert pattern in text, f"{pattern} is missing from .gitignore"


def test_no_api_key_literal_in_project_files() -> None:
    offenders = []
    for path in _project_files():
        if path.suffix not in SCANNED_SUFFIXES and path.name != ".env.example":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if API_KEY_RE.search(text):
            offenders.append(str(path.relative_to(PROJECT_ROOT)))
    assert offenders == []


def test_synthetic_dataset_uses_only_documentation_or_private_ips() -> None:
    if not SAMPLE_PATH.exists():
        import pytest
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    text = SAMPLE_PATH.read_text(encoding="utf-8")
    public_found = []
    for match in IPV4_RE.findall(text):
        try:
            address = ipaddress.ip_address(match)
        except ValueError:
            continue
        if address.is_private:
            continue
        if not any(address in network for network in DOCUMENTATION_NETWORKS):
            public_found.append(match)
    assert public_found == [], f"Unexpected public IPs in synthetic data: {sorted(set(public_found))[:5]}"


def test_upload_size_limit_is_set_and_reasonable() -> None:
    limit = get_settings().max_upload_bytes
    assert 0 < limit <= 50 * 1024 * 1024