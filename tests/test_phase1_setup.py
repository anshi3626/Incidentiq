"""Phase 1 tests: prove the skeleton, configuration, and health check work."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_health_endpoint_returns_ok() -> None:
    client = TestClient(create_app())

    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "IncidentIQ"


def test_api_key_is_hidden_from_settings_repr() -> None:
    settings = Settings(ai_api_key="super-secret-value")

    assert "super-secret-value" not in repr(settings)


def test_upload_limit_converts_megabytes_to_bytes() -> None:
    settings = Settings(max_upload_mb=10)

    assert settings.max_upload_bytes == 10 * 1024 * 1024


def test_default_ai_provider_is_demo_mode() -> None:
    settings = Settings()

    assert settings.ai_provider == "demo"
    assert settings.ai_api_key is None