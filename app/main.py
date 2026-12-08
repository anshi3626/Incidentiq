"""Application entry point.

Run the server from the project root with:
    python -m app.main

Then open http://127.0.0.1:8000/docs for the interactive API docs.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI

from app.core.config import PROJECT_ROOT, get_settings
from app.core.logging_config import configure_logging

logger = logging.getLogger("incidentiq")


def create_app() -> FastAPI:
    """Build and configure the FastAPI application.

    A factory function makes testing easier: each test can create
    a fresh app instead of sharing a global one.
    """
    settings = get_settings()
    configure_logging(settings.log_level)

    # Make sure the runtime data folder exists before any module writes to it.
    (PROJECT_ROOT / "data" / "uploads").mkdir(parents=True, exist_ok=True)

    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="AI-powered incident report and timeline generator.",
    )

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        """Simple liveness check used by tests, Docker, and deployment platforms."""
        return {
            "status": "ok",
            "app": settings.app_name,
            "environment": settings.app_env,
        }

    logger.info("IncidentIQ started in %s mode", settings.app_env)
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)