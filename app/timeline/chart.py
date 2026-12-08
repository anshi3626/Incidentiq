"""Interactive Plotly timeline.

Confirmed events, analyst observations, and hypotheses are drawn with
different markers, so an unconfirmed pattern never looks like evidence.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import plotly.graph_objects as go

from app.schemas.timeline import Timeline, TimelineEntry

SYMBOLS = {"CONFIRMED": "circle", "ANALYST_OBSERVATION": "diamond", "HYPOTHESIS": "x"}


def _local(value: datetime, zone: timezone) -> datetime:
    # Plotly works best with naive datetimes already in the display zone.
    return value.astimezone(zone).replace(tzinfo=None)


def _hover(entry: TimelineEntry, zone: timezone) -> str:
    local_time = entry.timestamp.astimezone(zone).strftime("%Y-%m-%d %H:%M:%S %Z")
    return (
        f"{local_time}<br>{entry.description}<br>"
        f"Event: {entry.source_event_id or '-'}<br>"
        f"Status: {entry.status}<br>"
        f"Host: {entry.hostname or '-'} | User: {entry.username or '-'}"
    )


def build_figure(timeline: Timeline, utc_offset_minutes: int = 0, zone_label: str = "UTC") -> go.Figure:
    zone = timezone(timedelta(minutes=utc_offset_minutes), zone_label)
    figure = go.Figure()

    categories = sorted({entry.category for entry in timeline.entries})
    for category in categories:
        items = [e for e in timeline.entries if e.category == category]
        figure.add_trace(go.Scatter(
            x=[_local(e.timestamp, zone) for e in items],
            y=[category] * len(items),
            mode="markers",
            name=category,
            marker={"size": 6, "symbol": [SYMBOLS[e.status] for e in items]},
            text=[_hover(e, zone) for e in items],
            hovertemplate="%{text}<extra></extra>",
        ))

    if timeline.hypotheses:
        figure.add_trace(go.Scatter(
            x=[_local(e.timestamp, zone) for e in timeline.hypotheses],
            y=["Hypothesis (unconfirmed)"] * len(timeline.hypotheses),
            mode="markers",
            name="Hypotheses (unconfirmed)",
            marker={"size": 12, "symbol": "x", "color": "orange"},
            text=[_hover(e, zone) for e in timeline.hypotheses],
            hovertemplate="%{text}<extra></extra>",
        ))

    figure.update_layout(
        title=f"Incident timeline (times in {zone_label})",
        xaxis_title="Time",
        yaxis_title="Category",
        height=500,
        legend_title_text="Category",
    )
    return figure