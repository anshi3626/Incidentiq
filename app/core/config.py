"""Central configuration.

All settings come from environment variables (or a local .env file).
Nothing secret is hardcoded in the source code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

# The project root is three levels up from this file:
# app/core/config.py -> app/core -> app -> project root
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE_URL: str = f"sqlite:///{PROJECT_ROOT / 'data' / 'incidentiq.db'}"


@dataclass(frozen=True)
class Settings:
    """Typed, immutable application settings."""

    app_name: str = "IncidentIQ"
    app_env: str = "development"
    log_level: str = "INFO"
    database_url: str = DEFAULT_DATABASE_URL
    max_upload_mb: int = 10
    ai_provider: str = "demo"
    # repr=False keeps the key out of logs and tracebacks.
    ai_api_key: str | None = field(default=None, repr=False)
    enable_external_ti: bool = False

    @property
    def max_upload_bytes(self) -> int:
        """Upload limit converted to bytes, for file-size checks."""
        return self.max_upload_mb * 1024 * 1024


def _env_str(name: str, default: str) -> str:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip()


def _env_int(name: str, default: int) -> int:
    raw = _env_str(name, str(default))
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


def _env_bool(name: str, default: bool) -> bool:
    raw = _env_str(name, "true" if default else "false")
    return raw.lower() in {"1", "true", "yes", "on"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load settings once and reuse them everywhere."""
    load_dotenv(PROJECT_ROOT / ".env")  # does nothing if .env is missing

    return Settings(
        app_name=_env_str("APP_NAME", "IncidentIQ"),
        app_env=_env_str("APP_ENV", "development"),
        log_level=_env_str("LOG_LEVEL", "INFO").upper(),
        database_url=_env_str("DATABASE_URL", DEFAULT_DATABASE_URL),
        max_upload_mb=_env_int("MAX_UPLOAD_MB", 10),
        ai_provider=_env_str("AI_PROVIDER", "demo").lower(),
        ai_api_key=_env_str("AI_API_KEY", "") or None,
        enable_external_ti=_env_bool("ENABLE_EXTERNAL_TI", False),
    )