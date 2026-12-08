"""IncidentIQ dashboard - enterprise SOC dark-mode redesign.

Run from the project root:
    streamlit run app/dashboard/streamlit_app.py

All backend logic (parsing, analysis, masking, filtering, tab behaviour) is
unchanged. This file only replaces the presentation layer with a custom
Cyber-SOC design system (layered slate palette, Inter + JetBrains Mono,
custom KPI cards, div/grid data tables with pill badges, themed Plotly
chart and a cleaned-up Streamlit shell).

Note on tables: Streamlit's markdown sanitizer strips <table>/<thead>/<tr>/<td>
tags, which collapses real tables into inline paragraphs. Every table here is
therefore built from <div>/<span> elements laid out with CSS grid, which the
sanitizer leaves intact.
"""

from __future__ import annotations

import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.dashboard.services import (  # noqa: E402
    STATUS_FILTERS,
    UTC_OFFSET_IST,
    analyse_upload,
    gap_rows,
    hypothesis_rows,
    indicator_rows,
    indicator_status_counts,
    load_sample_bytes,
    problem_rows,
    report_sections,
    timeline_rows,
    unique_verified_count,
)
from app.privacy.masking import mask_analysis  # noqa: E402
from app.privacy.pseudonymize import load_key  # noqa: E402
from app.timeline.chart import build_figure  # noqa: E402


# ---------------------------------------------------------------------------
# Design tokens
# ---------------------------------------------------------------------------
# Centralised palette so the CSS and the Python HTML builders never drift.
THEME = {
    "bg": "#0B0F19",
    "surface": "#111827",
    "border": "#1E293B",
    "hover": "#1E293B",
    "accent": "#38BDF8",
    "accent_dark": "#0EA5E9",
    "text": "#F8FAFC",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "emerald": "#10B981",
    "amber": "#F59E0B",
    "crimson": "#EF4444",
    "cobalt": "#3B82F6",
}

# Logical column names whose cell values should be rendered in the mono face.
MONO_COLUMNS = {
    "event", "event_id", "event id", "id",
    "time", "time (utc)", "time_utc", "timestamp", "start", "end",
    "start (utc)", "end (utc)", "duration",
    "value", "ioc", "indicator", "hash", "ip", "src", "dst", "source",
    "destination", "source_event", "source event",
    "rule", "rule_name", "rule name",
    "user", "host", "hostname", "host name",
    "count",
}

# Logical column names rendered as translucent pill badges.
PILL_COLUMNS = {"status", "category", "severity", "type", "state", "level", "kind"}

# Structured column specs for the Timeline and IOC tables.
# Each entry: (display header, logical name, candidate source keys to try).
TIMELINE_COLUMNS: list[tuple[str, str, list[str]]] = [
    ("Time (UTC)", "time (utc)",
     ["time (utc)", "time_utc", "time", "timestamp", "utc", "when", "date", "datetime"]),
    ("Event ID", "event",
     ["event", "event_id", "event id", "eventid", "id"]),
    ("Category", "category",
     ["category", "cat", "type", "event_type", "event type"]),
    ("Status", "status",
     ["status", "state", "confidence"]),
    ("Host", "host",
     ["host", "hostname", "host name", "source_host", "src_host",
      "destination_host", "dst_host", "destination", "endpoint", "machine"]),
    ("User", "user",
     ["user", "username", "user name", "actor", "account", "subject"]),
    ("Description", "description",
     ["description", "desc", "detail", "details", "message", "summary",
      "rule", "rule_name", "rule name", "action", "activity"]),
]

IOC_COLUMNS: list[tuple[str, str, list[str]]] = [
    ("Value", "value",
     ["value", "ioc", "indicator", "hash", "ip", "ip_address", "domain",
      "url", "data", "pattern"]),
    ("Type", "type",
     ["type", "kind", "ioc_type", "ioc type", "category"]),
    ("Status", "status",
     ["status", "state", "confidence"]),
    ("Source Event", "source_event",
     ["source_event", "source event", "src_event", "event", "event_id",
      "event id", "source", "src", "first_seen", "origin"]),
    ("Internal", "internal",
     ["internal", "is_internal", "internal_flag", "internal flag"]),
    ("Evidence", "evidence",
     ["evidence", "proof", "source_detail", "source detail", "detail",
      "details", "note", "notes", "context", "reference", "ref"]),
]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _pill_kind(text: object) -> str:
    """Map a status / category value to a semantic colour kind.

    Negative/uncertain forms are checked FIRST because they contain positive
    substrings (e.g. "UNCONFIRMED" contains "CONFIRMED"; "UNVERIFIED" contains
    "VERIFIED"). Without that ordering they would wrongly map to emerald.
    """
    t = str(text).upper()
    # 1. Uncertain / negative / warning (must precede the positive matches).
    if any(k in t for k in ("UNCONFIRM", "UNVERIF", "NOT VERIFIED", "NOT CONFIRMED",
                            "DISPUTED", "REJECTED", "FALSE POSITIVE", "FALSE_POSITIVE",
                            "HYPOTH", "WARN", "SUSPIC", "REVIEW", "PENDING",
                            "UNKNOWN", "GAP", "MISSING")):
        return "amber"
    # 2. Verified / positive.
    if any(k in t for k in ("VERIFIED", "CONFIRMED", "PASS", "OK", "CLEAN",
                            "RESOLVED", "TRUE", "SAFE", "YES")):
        return "emerald"
    # 3. Critical / malicious.
    if any(k in t for k in ("MALWARE", "CRIT", "NETWORK", "ALERT", "FAIL",
                            "ERROR", "BLOCK", "C2", "MALICIOUS", "DENIED")):
        return "crimson"
    # 4. Auth / info.
    if any(k in t for k in ("AUTH", "LOGIN", "LOGON", "LOGOUT", "SESSION",
                            "INFO", "PRIVILEGE")):
        return "cobalt"
    return "slate"


def _find(row: dict, candidates: list[str]) -> object:
    """Return the first matching value from ``row`` for any candidate key
    (case-insensitive, whitespace-insensitive), else None."""
    lookup = {(k or "").strip().lower(): k for k in row.keys()}
    for cand in candidates:
        key = lookup.get(cand.strip().lower())
        if key is not None:
            val = row.get(key)
            if val is not None and val != "":
                return val
    return None


def _render_cell(logical_name: str, value: object) -> str:
    """Render the inner HTML for one cell, honouring pill/mono styling."""
    text = "" if value is None else str(value)
    safe = html.escape(text)
    lname = logical_name.strip().lower()

    if lname in PILL_COLUMNS and text:
        kind = _pill_kind(text)
        return f'<span class="iiq-pill iiq-pill-{kind}">{safe}</span>'

    if lname == "internal":
        # Boolean-ish: render as a small Yes/No pill.
        tlow = text.strip().lower()
        if tlow in ("true", "yes", "1", "y", "internal"):
            return '<span class="iiq-pill iiq-pill-emerald">Yes</span>'
        if tlow in ("false", "no", "0", "n", "external"):
            return '<span class="iiq-pill iiq-pill-slate">No</span>'
        return f'<span class="iiq-mono">{safe}</span>' if text else _dash()

    if lname in MONO_COLUMNS and text:
        return f'<span class="iiq-mono">{safe}</span>'

    if not text:
        return _dash()
    return safe


def _dash() -> str:
    return '<span class="iiq-muted">—</span>'


def _cols_class(n: int) -> str:
    """Pick a CSS column-count preset class for a generic N-column table."""
    if n <= 1:
        return "iiq-cols-1"
    if n == 2:
        return "iiq-cols-2"
    if n == 3:
        return "iiq-cols-3"
    if n == 4:
        return "iiq-cols-4"
    if n == 5:
        return "iiq-cols-5"
    if n == 6:
        return "iiq-cols-6"
    if n == 7:
        return "iiq-cols-7"
    return "iiq-cols-8"


# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------
SOC_CSS = """
<!-- ===== IncidentIQ SOC design system ===== -->
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

:root {
  --bg: #0B0F19;
  --surface: #111827;
  --border: #1E293B;
  --hover: #1E293B;
  --accent: #38BDF8;
  --accent-dark: #0EA5E9;
  --text: #F8FAFC;
  --text-2: #94A3B8;
  --text-3: #64748B;
  --emerald: #10B981;
  --amber: #F59E0B;
  --crimson: #EF4444;
  --cobalt: #3B82F6;
  --radius: 10px;
  --radius-sm: 8px;
}

/* ---------- hide default Streamlit chrome ---------- */
#MainMenu {visibility: hidden !important;}
footer {visibility: hidden !important;}
header[data-testid="stHeader"] {background: transparent !important; height: 0 !important;}
#stDecoration {display: none !important;}
#stToolbar {display: none !important;}
.stApp > header {height: 0 !important; min-height: 0 !important;}
.stDeployButton {display: none !important;}

/* ---------- app shell ---------- */
.stApp {
  background-color: var(--bg);
  color: var(--text);
  font-family: 'Inter', -apple-system, system-ui, sans-serif;
  -webkit-font-smoothing: antialiased;
}
.stApp, .stApp p, .stApp span, .stApp li, .stApp label {color: var(--text-2);}
.stApp h1, .stApp h2, .stApp h3, .stApp h4 {
  color: var(--text);
  font-family: 'Inter', sans-serif;
  letter-spacing: -0.02em;
  font-weight: 700;
}
.block-container {padding-top: 1.2rem !important; padding-bottom: 3rem !important; max-width: 1400px;}

/* ---------- app header ---------- */
.iiq-header {
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; padding: 18px 22px; margin: 0 0 22px 0;
  background: linear-gradient(180deg, #111827 0%, #0F172A 100%);
  border: 1px solid var(--border); border-radius: 14px;
  box-shadow: 0 1px 0 rgba(255,255,255,0.02) inset, 0 8px 24px rgba(0,0,0,0.35);
}
.iiq-brand {display: flex; align-items: center; gap: 14px;}
.iiq-shield {
  width: 44px; height: 44px; flex: 0 0 44px;
  display: grid; place-items: center;
  background: radial-gradient(circle at 30% 30%, rgba(56,189,248,0.18), rgba(56,189,248,0));
  border: 1px solid rgba(56,189,248,0.35); border-radius: 12px;
}
.iiq-shield svg {width: 26px; height: 26px; display: block;}
.iiq-title {
  font-family: 'Inter', sans-serif; font-size: 22px; font-weight: 800;
  letter-spacing: -0.03em; color: var(--text); line-height: 1.1;
}
.iiq-sub {
  font-family: 'JetBrains Mono', monospace; font-size: 11px;
  letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-3); margin-top: 4px;
}
.iiq-status-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 7px 14px; background: rgba(245, 158, 11, 0.10);
  border: 1px solid rgba(245, 158, 11, 0.40); border-radius: 999px;
  font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 600;
  letter-spacing: 0.10em; color: var(--amber); text-transform: uppercase; white-space: nowrap;
}
.iiq-status-dot {
  width: 8px; height: 8px; border-radius: 50%; background: var(--amber);
  animation: iiq-pulse 2s infinite;
}
@keyframes iiq-pulse {
  0% {box-shadow: 0 0 0 0 rgba(245,158,11,0.55);}
  70% {box-shadow: 0 0 0 7px rgba(245,158,11,0);}
  100% {box-shadow: 0 0 0 0 rgba(245,158,11,0);}
}

/* ---------- sidebar ---------- */
section[data-testid="stSidebar"] {
  background-color: var(--surface);
  border-right: 1px solid var(--border);
}
section[data-testid="stSidebar"] .stMarkdown h1,
section[data-testid="stSidebar"] .stMarkdown h2,
section[data-testid="stSidebar"] .stMarkdown h3 {color: var(--text);}

.iiq-side-title {
  display: flex; align-items: center; gap: 10px;
  font-family: 'Inter', sans-serif; font-weight: 700; font-size: 13px;
  letter-spacing: 0.14em; text-transform: uppercase; color: var(--text-2);
  padding-bottom: 12px; margin-bottom: 6px;
  border-bottom: 1px solid var(--border);
}
.iiq-side-title .dot {width: 6px; height: 6px; border-radius: 50%; background: var(--accent);}

/* Flat section labels — no wrapping boxes (avoids hollow/empty boxes). */
.iiq-side-label {
  font-family: 'JetBrains Mono', monospace; font-size: 10px;
  letter-spacing: 0.14em; text-transform: uppercase; color: var(--text-3);
  margin: 20px 0 8px 0; padding-bottom: 6px;
  border-bottom: 1px solid var(--border);
  font-weight: 600;
}
.iiq-side-label:first-child {margin-top: 0;}
.iiq-side-help {
  font-family: 'Inter', sans-serif; font-size: 12px; color: var(--text-3);
  margin: -2px 0 10px 0; line-height: 1.5;
}

/* file uploader */
section[data-testid="stSidebar"] [data-testid="stFileUploader"] {
  border: 1px dashed #334155 !important;
  background: #0B0F19 !important;
  border-radius: var(--radius-sm) !important;
  padding: 10px !important;
}
section[data-testid="stSidebar"] [data-testid="stFileUploader"] section {background: transparent !important;}
section[data-testid="stSidebar"] [data-testid="stFileUploader"] label,
section[data-testid="stSidebar"] [data-testid="stFileUploader"] span {color: var(--text-2) !important;}

/* buttons — solid high-contrast cyan with near-black bold text */
.stButton > button,
.stButton button {
  background-color: #38BDF8 !important;
  background-image: none !important;
  color: #0B0F15 !important;
  border: 1px solid #38BDF8 !important;
  border-radius: var(--radius-sm) !important;
  font-family: 'Inter', sans-serif !important;
  font-weight: 700 !important;
  font-size: 14px !important;
  letter-spacing: 0;
  padding: 10px 16px !important;
  width: 100%;
  box-shadow: 0 6px 18px rgba(56,189,248,0.25);
  transition: transform .12s ease, box-shadow .12s ease, filter .12s ease;
}
.stButton > button:hover,
.stButton button:hover {
  filter: brightness(1.05);
  transform: translateY(-1px);
  box-shadow: 0 10px 22px rgba(56,189,248,0.35);
  background-color: #38BDF8 !important;
}
/* Force the inner text color too — Streamlit nests <p>/<span>/<div> inside the
   button and its own rule can otherwise override the button color. */
.stButton > button p, .stButton > button span, .stButton > button div,
.stButton button p, .stButton button span, .stButton button div {
  color: #0B0F15 !important;
  font-weight: 700 !important;
  font-family: 'Inter', sans-serif !important;
}

/* checkboxes */
.stCheckbox, .stCheckbox label, .stCheckbox span {color: var(--text-2) !important;}
.stCheckbox [data-baseweb="checkbox"] {background-color: var(--bg);}

/* selectbox */
[data-baseweb="select"] > div {
  background-color: var(--bg) !important;
  border-color: var(--border) !important;
  color: var(--text) !important;
}
[data-baseweb="select"] [role="listbox"] {background-color: var(--surface) !important;}

/* ---------- KPI cards ---------- */
.iiq-kpi-grid {display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 22px;}
.iiq-kpi {
  position: relative; background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 16px 18px; overflow: hidden;
  box-shadow: 0 1px 0 rgba(255,255,255,0.02) inset;
  transition: border-color .15s ease, transform .15s ease;
}
.iiq-kpi:hover {border-color: #334155; transform: translateY(-1px);}
.iiq-kpi::before {content: ""; position: absolute; top: 0; left: 0; right: 0; height: 3px; background: var(--accent);}
.iiq-kpi.k-cyan::before    {background: var(--accent);}
.iiq-kpi.k-emerald::before {background: var(--emerald);}
.iiq-kpi.k-amber::before   {background: var(--amber);}
.iiq-kpi.k-crimson::before {background: var(--crimson);}
.iiq-kpi-row {display: flex; align-items: center; gap: 12px;}
.iiq-kpi-icon {
  width: 38px; height: 38px; flex: 0 0 38px; display: grid; place-items: center;
  border-radius: 10px; background: rgba(56,189,248,0.10); border: 1px solid rgba(56,189,248,0.20);
}
.iiq-kpi.k-emerald .iiq-kpi-icon {background: rgba(16,185,129,0.10); border-color: rgba(16,185,129,0.22);}
.iiq-kpi.k-amber   .iiq-kpi-icon {background: rgba(245,158,11,0.10); border-color: rgba(245,158,11,0.22);}
.iiq-kpi.k-crimson .iiq-kpi-icon {background: rgba(239,68,68,0.10);  border-color: rgba(239,68,68,0.22);}
.iiq-kpi-icon svg {width: 20px; height: 20px; display: block;}
.iiq-kpi-meta {display: flex; flex-direction: column; min-width: 0;}
.iiq-kpi-label {
  font-family: 'JetBrains Mono', monospace; font-size: 10px;
  letter-spacing: 0.12em; text-transform: uppercase; color: var(--text-3);
}
.iiq-kpi-value {
  font-family: 'JetBrains Mono', monospace; font-size: 26px; font-weight: 700;
  color: var(--text); font-variant-numeric: tabular-nums; line-height: 1.1; margin-top: 2px;
}

/* ---------- tabs ---------- */
.stTabs {margin-top: 4px;}
.stTabs [data-baseweb="tab-list"] {
  gap: 4px; background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 5px;
  box-shadow: 0 1px 0 rgba(255,255,255,0.02) inset;
}
.stTabs [data-baseweb="tab"] {
  background-color: transparent !important; border-radius: 8px !important;
  color: var(--text-2) !important; padding: 9px 18px !important;
  font-family: 'Inter', sans-serif !important; font-weight: 500 !important;
  font-size: 14px !important; letter-spacing: -0.01em;
  transition: background-color .15s ease, color .15s ease;
}
.stTabs [data-baseweb="tab"]:hover {background-color: var(--hover) !important; color: var(--text) !important;}
.stTabs [data-baseweb="tab"][aria-selected="true"],
.stTabs [data-baseweb="tab"][aria-selected="true"] p {
  background-color: rgba(56,189,248,0.12) !important;
  color: var(--accent) !important; font-weight: 600 !important;
}
.stTabs [data-baseweb="tab-highlight"] {background-color: var(--accent) !important; height: 3px !important;}
.stTabs [data-baseweb="tab-border-bottom"] {display: none !important;}
.stTabs [data-baseweb="tab-border-top"] {display: none !important;}

/* ---------- section headings inside tabs ---------- */
.iiq-section {margin: 22px 0 10px 0; display: flex; align-items: center; gap: 10px;}
.iiq-section .bar {width: 3px; height: 16px; background: var(--accent); border-radius: 2px;}
.iiq-section h3 {
  margin: 0 !important; font-family: 'Inter', sans-serif; font-weight: 600;
  font-size: 15px; color: var(--text); letter-spacing: -0.01em;
}
.iiq-section .count {
  font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--text-3);
  background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 2px 8px;
}

/* ---------- alert / status banners ---------- */
.stAlert, [data-testid="stAlert"] {
  border-radius: var(--radius-sm) !important;
  border: 1px solid var(--border) !important;
  background: var(--surface) !important;
}
.stSuccess, [data-testid="stAlert-container"] [data-baseweb="notification"] {background: var(--surface) !important;}

/* ---------- chart card ---------- */
.iiq-card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 14px; margin-bottom: 18px;
  box-shadow: 0 1px 0 rgba(255,255,255,0.02) inset;
}
.iiq-card-header {display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;}
.iiq-card-title {font-family: 'Inter', sans-serif; font-weight: 600; font-size: 14px; color: var(--text);}
.iiq-card-legend {font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--text-3);}

/* ---------- data tables (div/span CSS-grid; sanitizer-safe) ---------- */
.iiq-grid-wrap {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-top: 8px;
  background: var(--surface);
  -webkit-overflow-scrolling: touch;
}
.iiq-grid-head,
.iiq-grid-row {
  display: grid;
  align-items: center;
  width: max-content;
  min-width: 100%;
  box-sizing: border-box;
}
.iiq-grid-head {
  background: #0F172A;
  border-bottom: 1px solid var(--border);
  position: sticky; top: 0; z-index: 1;
}
.iiq-grid-head .iiq-cell {
  font-family: 'JetBrains Mono', monospace;
  font-size: 10px; letter-spacing: 0.10em; text-transform: uppercase;
  color: var(--text-3); font-weight: 600; padding: 11px 14px; white-space: nowrap;
}
.iiq-grid-body .iiq-grid-row {border-bottom: 1px solid var(--border);}
.iiq-grid-body .iiq-grid-row:nth-child(even) {background: rgba(255,255,255,0.015);}
.iiq-grid-body .iiq-grid-row:hover {background: rgba(56,189,248,0.07);}
.iiq-grid-body .iiq-grid-row:last-child {border-bottom: none;}

.iiq-cell {
  padding: 10px 14px;
  color: var(--text-2);
  font-family: 'Inter', sans-serif;
  font-size: 13px;
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
  line-height: 1.45;
}
.iiq-mono {
  font-family: 'JetBrains Mono', monospace;
  color: var(--text);
  font-size: 12.5px;
  word-break: break-all;
}
.iiq-muted {color: var(--text-3);}

.iiq-empty {
  padding: 22px; text-align: center; color: var(--text-3);
  font-family: 'Inter', sans-serif; font-size: 13px;
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); margin-top: 8px;
}

/* pills */
.iiq-pill {
  display: inline-flex; align-items: center; gap: 6px;
  font-family: 'JetBrains Mono', monospace; font-size: 10.5px; font-weight: 600;
  letter-spacing: 0.06em; text-transform: uppercase;
  padding: 3px 10px; border-radius: 999px; white-space: nowrap;
  border: 1px solid transparent;
}
.iiq-pill::before {content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor;}
.iiq-pill-emerald {background: rgba(16,185,129,0.15);  color: #34D399; border-color: rgba(16,185,129,0.30);}
.iiq-pill-amber   {background: rgba(245,158,11,0.15);  color: #FBBF24; border-color: rgba(245,158,11,0.30);}
.iiq-pill-crimson {background: rgba(239,68,68,0.15);   color: #F87171; border-color: rgba(239,68,68,0.30);}
.iiq-pill-cobalt  {background: rgba(59,130,246,0.15);  color: #60A5FA; border-color: rgba(59,130,246,0.30);}
.iiq-pill-slate   {background: rgba(148,163,184,0.12); color: #CBD5E1; border-color: rgba(148,163,184,0.25);}

/* ---------- column presets (no inline styles; sanitizer-safe) ---------- */
.iiq-cols-1 .iiq-grid-head, .iiq-cols-1 .iiq-grid-row {grid-template-columns: 1fr;}
.iiq-cols-2 .iiq-grid-head, .iiq-cols-2 .iiq-grid-row {grid-template-columns: 2fr 1fr;}
.iiq-cols-3 .iiq-grid-head, .iiq-cols-3 .iiq-grid-row {grid-template-columns: repeat(3, minmax(120px, 1fr));}
.iiq-cols-4 .iiq-grid-head, .iiq-cols-4 .iiq-grid-row {grid-template-columns: repeat(4, minmax(120px, 1fr));}
.iiq-cols-5 .iiq-grid-head, .iiq-cols-5 .iiq-grid-row {grid-template-columns: repeat(5, minmax(110px, 1fr));}
.iiq-cols-6 .iiq-grid-head, .iiq-cols-6 .iiq-grid-row {grid-template-columns: repeat(6, minmax(100px, 1fr));}
.iiq-cols-7 .iiq-grid-head, .iiq-cols-7 .iiq-grid-row {grid-template-columns: repeat(7, minmax(100px, 1fr));}
.iiq-cols-8 .iiq-grid-head, .iiq-cols-8 .iiq-grid-row {grid-template-columns: repeat(8, minmax(90px, 1fr));}

/* Structured Timeline table — 7 distinct columns. */
.iiq-cols-timeline .iiq-grid-head,
.iiq-cols-timeline .iiq-grid-row {
  grid-template-columns: 170px 130px 150px 130px 150px 150px minmax(220px, 1fr);
}
/* Structured IOC table — 6 distinct columns. */
.iiq-cols-ioc .iiq-grid-head,
.iiq-cols-ioc .iiq-grid-row {
  grid-template-columns: minmax(200px, 1.6fr) 130px 130px 150px 110px minmax(180px, 1fr);
}

/* ---------- responsive ---------- */
@media (max-width: 880px) {
  .iiq-kpi-grid {grid-template-columns: repeat(2, 1fr);}
  .iiq-header {flex-direction: column; align-items: flex-start;}
}

/* hide native metric (we use HTML KPI cards) */
[data-testid="stMetric"] {display: none !important;}
.stMarkdown p {color: var(--text-2); line-height: 1.6;}
</style>
"""


# ---------------------------------------------------------------------------
# Inline SVG icons
# ---------------------------------------------------------------------------
SHIELD_SVG = """
<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 2.5 L4.5 5.2 V11 C4.5 15.8 7.6 20 12 21.5 C16.4 20 19.5 15.8 19.5 11 V5.2 Z"
        stroke="#38BDF8" stroke-width="1.4" stroke-linejoin="round" fill="rgba(56,189,248,0.06)"/>
  <circle cx="12" cy="11" r="3.2" stroke="#38BDF8" stroke-width="1.2" fill="none"/>
  <path d="M12 7.8 V11 M14.4 9.4 L12 11" stroke="#38BDF8" stroke-width="1.2" stroke-linecap="round"/>
  <path d="M12 2.5 V4.2" stroke="#38BDF8" stroke-width="1.2" stroke-linecap="round" opacity="0.6"/>
</svg>
"""

ICON_EVENTS = '<svg viewBox="0 0 24 24" fill="none"><path d="M4 6h16M4 12h16M4 18h10" stroke="#38BDF8" stroke-width="2" stroke-linecap="round"/></svg>'
ICON_IOC = '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8" stroke="#10B981" stroke-width="2"/><circle cx="12" cy="12" r="3" fill="#10B981"/></svg>'
ICON_HYPOTH = '<svg viewBox="0 0 24 24" fill="none"><path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.7.7 1 1.2 1 2.5h6c0-1.3.3-1.8 1-2.5A6 6 0 0 0 12 3Z" stroke="#F59E0B" stroke-width="2" stroke-linejoin="round"/></svg>'
ICON_GAP = '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8" stroke="#EF4444" stroke-width="2"/><path d="M12 8v4l3 2" stroke="#EF4444" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'


# ---------------------------------------------------------------------------
# HTML component builders
# ---------------------------------------------------------------------------
def app_header_html() -> str:
    return f"""
<div class="iiq-header">
  <div class="iiq-brand">
    <div class="iiq-shield">{SHIELD_SVG}</div>
    <div>
      <div class="iiq-title">IncidentIQ</div>
      <div class="iiq-sub">Security Operations Center &middot; Investigation Console</div>
    </div>
  </div>
  <div class="iiq-status-badge">
    <span class="iiq-status-dot"></span> Synthetic Demo Mode
  </div>
</div>
"""


def kpi_cards_html(events: int, iocs: int, hypotheses: int, gaps: int) -> str:
    def fmt(n: int) -> str:
        return f"{n:,}"

    cards = [
        ("k-cyan",    ICON_EVENTS, "Events",            fmt(events)),
        ("k-emerald", ICON_IOC,    "Unique Verified IOCs", fmt(iocs)),
        ("k-amber",   ICON_HYPOTH, "Hypotheses",        fmt(hypotheses)),
        ("k-crimson", ICON_GAP,    "Gaps Over 12h",     fmt(gaps)),
    ]
    inner = []
    for kind, icon, label, value in cards:
        inner.append(
            f"""<div class="iiq-kpi {kind}">
  <div class="iiq-kpi-row">
    <div class="iiq-kpi-icon">{icon}</div>
    <div class="iiq-kpi-meta">
      <div class="iiq-kpi-label">{label}</div>
      <div class="iiq-kpi-value">{value}</div>
    </div>
  </div>
</div>"""
        )
    return f'<div class="iiq-kpi-grid">{"".join(inner)}</div>'


def section_header_html(title: str, count: int | None = None) -> str:
    badge = f'<span class="count">{count:,}</span>' if count is not None else ""
    return f'<div class="iiq-section"><span class="bar"></span><h3>{html.escape(title)}</h3>{badge}</div>'


def _cell(logical_name: str, value: object) -> str:
    """Wrap a cell's inner HTML in a grid cell div."""
    return f'<div class="iiq-cell">{_render_cell(logical_name, value)}</div>'


def _empty_html(text: str) -> str:
    return f'<div class="iiq-empty">{html.escape(text)}</div>'


def structured_table_html(
    rows: list[dict],
    empty_text: str,
    spec: list[tuple[str, str, list[str]]],
    cols_class: str,
) -> str:
    """Render a structured table with fixed columns (Timeline / IOCs)."""
    if not rows:
        return _empty_html(empty_text)

    head_cells = "".join(
        f'<div class="iiq-cell">{html.escape(header)}</div>'
        for header, _logical, _cands in spec
    )
    body_rows = []
    for row in rows:
        cells = "".join(
            _cell(logical, _find(row, cands))
            for _header, logical, cands in spec
        )
        body_rows.append(f'<div class="iiq-grid-row">{cells}</div>')
    body = "".join(body_rows)

    return f"""
<div class="iiq-grid-wrap {cols_class}">
  <div class="iiq-grid-head">{head_cells}</div>
  <div class="iiq-grid-body">{body}</div>
</div>"""


def generic_table_html(rows: list[dict], empty_text: str) -> str:
    """Render an auto-columned grid table for arbitrary list-of-dicts."""
    if not rows:
        return _empty_html(empty_text)

    columns: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row.keys():
            if key not in seen:
                seen.add(key)
                columns.append(key)

    head_cells = "".join(
        f'<div class="iiq-cell">{html.escape(col)}</div>' for col in columns
    )
    body_rows = []
    for row in rows:
        cells = "".join(_cell(col, row.get(col)) for col in columns)
        body_rows.append(f'<div class="iiq-grid-row">{cells}</div>')
    body = "".join(body_rows)

    return f"""
<div class="iiq-grid-wrap {_cols_class(len(columns))}">
  <div class="iiq-grid-head">{head_cells}</div>
  <div class="iiq-grid-body">{body}</div>
</div>"""


def show_table(rows: list[dict], empty_text: str, kind: str = "generic") -> None:
    """Render a styled grid table.

    kind:
      - "timeline": structured 7-col Timeline entries table
      - "ioc":      structured 6-col IOC table
      - "generic" (default): auto-columned table for everything else
    """
    if kind == "timeline":
        html_str = structured_table_html(rows, empty_text, TIMELINE_COLUMNS, "iiq-cols-timeline")
    elif kind == "ioc":
        html_str = structured_table_html(rows, empty_text, IOC_COLUMNS, "iiq-cols-ioc")
    else:
        html_str = generic_table_html(rows, empty_text)
    st.markdown(html_str, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Plotly theme
# ---------------------------------------------------------------------------
def theme_plotly(fig: go.Figure) -> go.Figure:
    """Apply the SOC dark theme to a Plotly figure (in place + return)."""
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#111827",
        font=dict(family="Inter, sans-serif", size=12, color="#94A3B8"),
        title_font=dict(family="Inter, sans-serif", size=14, color="#F8FAFC"),
        legend=dict(
            orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1.0,
            bgcolor="rgba(0,0,0,0)",
            font=dict(family="JetBrains Mono, monospace", size=11, color="#94A3B8"),
            bordercolor="#1E293B",
        ),
        margin=dict(l=10, r=10, t=40, b=10),
        hoverlabel=dict(
            bgcolor="#0B0F19", bordercolor="#1E293B",
            font=dict(family="JetBrains Mono, monospace", size=12, color="#F8FAFC"),
        ),
        hovermode="closest",
    )
    fig.update_xaxes(
        gridcolor="#1E293B", zerolinecolor="#1E293B", linecolor="#1E293B",
        tickfont=dict(family="JetBrains Mono, monospace", size=10, color="#64748B"),
        title_font=dict(family="Inter, sans-serif", size=11, color="#94A3B8"),
    )
    fig.update_yaxes(
        gridcolor="#1E293B", zerolinecolor="#1E293B", linecolor="#1E293B",
        tickfont=dict(family="JetBrains Mono, monospace", size=10, color="#64748B"),
        title_font=dict(family="Inter, sans-serif", size=11, color="#94A3B8"),
    )
    for tr in fig.data:
        try:
            if hasattr(tr, "marker") and tr.marker is not None:
                tr.marker.line = dict(color="#0B0F19", width=1)
        except Exception:
            pass
    return fig


def chart_card_html(title: str, legend_hint: str) -> str:
    return f"""
<div class="iiq-card-header">
  <div class="iiq-card-title">{html.escape(title)}</div>
  <div class="iiq-card-legend">{html.escape(legend_hint)}</div>
</div>"""


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------
def main() -> None:
    st.set_page_config(page_title="IncidentIQ", layout="wide", initial_sidebar_state="expanded")

    # Inject design system CSS.
    st.markdown(SOC_CSS, unsafe_allow_html=True)

    # ---- Header ----
    st.markdown(app_header_html(), unsafe_allow_html=True)

    # ---- Sidebar (flat labels, no wrapping boxes) ----
    with st.sidebar:
        st.markdown(
            '<div class="iiq-side-title"><span class="dot"></span> Input Controls</div>',
            unsafe_allow_html=True,
        )

        st.markdown('<div class="iiq-side-label">Data Source</div>', unsafe_allow_html=True)
        uploaded = st.file_uploader(
            "Upload evidence file",
            type=["csv", "json", "txt"],
            label_visibility="collapsed",
        )

        st.markdown('<div class="iiq-side-label">Quick Start</div>', unsafe_allow_html=True)
        if st.button("Load synthetic sample", use_container_width=True):
            st.session_state["source"] = ("events.csv", load_sample_bytes())

        st.markdown('<div class="iiq-side-label">Privacy</div>', unsafe_allow_html=True)
        mask_personal = st.checkbox(
            "Mask personal data",
            value=True,
            help="Shows usernames, hostnames and internal IPs as tokens. Nothing is saved differently.",
        )

    if uploaded is not None:
        st.session_state["source"] = (uploaded.name, uploaded.getvalue())

    source = st.session_state.get("source")
    if source is None:
        st.info("Upload a file or load the synthetic sample from the sidebar.")
        st.stop()

    name, content = source
    if content is None:
        st.error("Synthetic sample not found. Run scripts/generate_synthetic_data.py first.")
        st.stop()

    outcome = analyse_upload(name, content, get_settings().max_upload_bytes)
    for problem in outcome.upload_check.problems:
        message = f"{problem.code}: {problem.message}"
        if problem.level == "ERROR":
            st.error(message)
        else:
            st.warning(message)

    if outcome.analysis is None:
        st.stop()

    analysis = outcome.analysis
    counts = indicator_status_counts(analysis.indicators)  # noqa: F841  (preserved from original wiring)
    if mask_personal:
        try:
            shown = mask_analysis(analysis, load_key())
        except ValueError as exc:
            st.error(str(exc))
            st.stop()
    else:
        shown = analysis

    # ---- KPI row ----
    n_events = len(analysis.events)
    n_iocs = unique_verified_count(analysis.indicators)
    n_hypotheses = len(analysis.timeline.hypotheses)
    n_gaps = len(analysis.timeline.gaps)
    st.markdown(kpi_cards_html(n_events, n_iocs, n_hypotheses, n_gaps), unsafe_allow_html=True)

    # ---- Tabs ----
    tab_timeline, tab_iocs, tab_report, tab_quality = st.tabs(
        ["Timeline", "IOCs", "Investigation", "Data quality"]
    )

    with tab_timeline:
        # Chart card
        st.markdown(
            f'<div class="iiq-card">{chart_card_html("Event Timeline", "Hover a marker for event details")}</div>',
            unsafe_allow_html=True,
        )
        fig = build_figure(shown.timeline, utc_offset_minutes=UTC_OFFSET_IST, zone_label="IST")
        fig = theme_plotly(fig)
        st.plotly_chart(fig, use_container_width=True, theme=None)

        st.markdown(section_header_html("Hypotheses (unconfirmed)", n_hypotheses), unsafe_allow_html=True)
        show_table(hypothesis_rows(shown.timeline), "No rule-based hypotheses were found.")

        gap_count = len(analysis.timeline.gaps)
        st.markdown(section_header_html("Gaps longer than 12 hours", gap_count), unsafe_allow_html=True)
        show_table(gap_rows(shown.timeline), "No gaps longer than 12 hours.")

        tl_rows = timeline_rows(shown.timeline)
        tl_count = len(tl_rows)
        st.markdown(section_header_html("Timeline entries", tl_count), unsafe_allow_html=True)
        show_table(tl_rows, "The timeline is empty.", kind="timeline")

    with tab_iocs:
        choice = st.selectbox("Filter by status", STATUS_FILTERS)
        ioc_rows = indicator_rows(shown.indicators, choice)
        st.markdown(section_header_html(f"Indicators · {choice}", len(ioc_rows)), unsafe_allow_html=True)
        show_table(ioc_rows, f"No indicators with status {choice}.", kind="ioc")

    with tab_report:
        if analysis.report is None or analysis.report_check is None:
            st.error(f"Report not accepted: {analysis.report_error}")
        else:
            if analysis.report_check.passed:
                st.success("Report checks passed.")
            else:
                st.error("Report checks failed. Do not use this report until the problems are fixed.")
            st.info("Hypotheses and generated text need analyst validation before they are used.")
            for title, body in report_sections(shown.report):
                st.markdown(section_header_html(title), unsafe_allow_html=True)
                st.markdown(body)

    with tab_quality:
        issue_rows = [{"issue": k, "count": v} for k, v in analysis.issue_counts.items()]
        st.markdown(section_header_html("Parsing and normalization issues", len(issue_rows)), unsafe_allow_html=True)
        show_table(issue_rows, "No parsing or normalization issues.")

        up_rows = problem_rows(outcome.upload_check)
        st.markdown(section_header_html("Upload checks", len(up_rows)), unsafe_allow_html=True)
        show_table(up_rows, "No upload problems found.")

        rep_rows = problem_rows(analysis.report_check)
        st.markdown(section_header_html("Report checks", len(rep_rows)), unsafe_allow_html=True)
        show_table(rep_rows, "No report check problems found.")


if __name__ == "__main__":
    main()