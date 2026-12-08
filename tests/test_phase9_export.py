"""Phase 9 tests: Markdown and PDF output, and the rule that blocks export when checks fail."""

from __future__ import annotations

import pytest

from app.dashboard.services import SAMPLE_PATH, analyse_upload
from app.export.markdown_export import build_markdown
from app.export.pdf_export import build_pdf
from app.export.service import ExportBlocked, export_report
from app.validation.models import CheckResult, Problem

MAX_BYTES = 10 * 1024 * 1024
HEADER = "event_id,timestamp,event_type,source_ip,destination_ip,username,hostname,event_description,file_hash"

BRUTE_ROWS = [
    f"EVT-{i},2026-11-01T08:{i:02d}:00Z,authentication_failure,203.0.113.5,10.10.0.5,alice,WS-1,Failed logon,"
    for i in range(1, 13)
]


def _analysis(content: bytes):
    analysis = analyse_upload("sample.csv", content, MAX_BYTES).analysis
    assert analysis is not None
    assert analysis.report is not None
    return analysis


def _brute():
    return _analysis((HEADER + "\n" + "\n".join(BRUTE_ROWS) + "\n").encode("utf-8"))


def test_markdown_has_all_sections_and_disclaimer() -> None:
    a = _brute()
    markdown = build_markdown(a.report, a.timeline, a.indicators)
    assert "## A. Executive summary" in markdown
    assert "## H. Lessons learned and limitations" in markdown
    assert "analyst validation" in markdown


def test_pdf_output_is_a_pdf() -> None:
    a = _brute()
    data = build_pdf(a.report, a.timeline, a.indicators)
    assert data.startswith(b"%PDF")
    assert len(data) > 1000


def test_export_is_blocked_when_checks_fail(tmp_path) -> None:
    a = _brute()
    failed = CheckResult(problems=[Problem(code="UNSUPPORTED_IP", message="Unsupported IP")])
    with pytest.raises(ExportBlocked):
        export_report(a.report, failed, a.timeline, a.indicators, "md", output_dir=tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_markdown_export_writes_a_file(tmp_path) -> None:
    a = _brute()
    path = export_report(a.report, a.report_check, a.timeline, a.indicators, "md", output_dir=tmp_path)
    assert path.suffix == ".md"
    assert path.parent == tmp_path
    assert "## A. Executive summary" in path.read_text(encoding="utf-8")


def test_pdf_export_writes_a_file(tmp_path) -> None:
    a = _brute()
    path = export_report(a.report, a.report_check, a.timeline, a.indicators, "pdf", output_dir=tmp_path)
    assert path.suffix == ".pdf"
    assert path.read_bytes().startswith(b"%PDF")


def test_unknown_format_is_rejected(tmp_path) -> None:
    a = _brute()
    with pytest.raises(ValueError):
        export_report(a.report, a.report_check, a.timeline, a.indicators, "docx", output_dir=tmp_path)


def test_phase2_sample_exports_as_markdown(tmp_path) -> None:
    if not SAMPLE_PATH.exists():
        pytest.skip("Run scripts/generate_synthetic_data.py first.")
    a = _analysis(SAMPLE_PATH.read_bytes())
    path = export_report(a.report, a.report_check, a.timeline, a.indicators, "md", output_dir=tmp_path)
    assert path.exists()