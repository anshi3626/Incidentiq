"""Export gate. A report is written to disk only after its report checks pass.
Personal fields are pseudonymized before export."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from app.export.markdown_export import build_markdown
from app.export.pdf_export import build_pdf
from app.privacy.pseudonymize import build_mapping, load_key, scrub_indicators, scrub_report
from app.schemas.indicators import Indicator
from app.schemas.investigation import InvestigationReport
from app.schemas.timeline import Timeline
from app.validation.models import CheckResult

PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = PROJECT_ROOT / "reports" / "output"
FORMATS = {"md", "pdf"}


class ExportBlocked(RuntimeError):
    """Report checks have not passed, so the report must not leave the app."""


def export_report(
    report: InvestigationReport,
    report_check: CheckResult | None,
    timeline: Timeline,
    indicators: list[Indicator],
    fmt: str,
    output_dir: Path | str = OUTPUT_DIR,
    key: bytes | None = None,
) -> Path:
    if fmt not in FORMATS:
        raise ValueError(f"Unsupported format '{fmt}'. Use md or pdf.")
    if report_check is None or not report_check.passed:
        raise ExportBlocked("Export blocked: report checks have not passed.")

    key = key or load_key()
    mapping = build_mapping(timeline, indicators, key)
    safe_report = scrub_report(report, mapping)
    safe_indicators = scrub_indicators(indicators, mapping)

    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = folder / f"incident_report_{stamp}.{fmt}"

    if fmt == "md":
        path.write_text(build_markdown(safe_report, timeline, safe_indicators), encoding="utf-8")
    else:
        path.write_bytes(build_pdf(safe_report, timeline, safe_indicators))
    return path