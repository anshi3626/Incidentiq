"""Converts a Windows Event CSV export into the IncidentIQ CSV format.

Run from the project root:
    python scripts\\convert_windows_logs.py data\\uploads\\sample_windows_events.csv data\\uploads\\converted_windows.csv
    python scripts\\convert_windows_logs.py <input> <output> <utc-offset-minutes>
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.ingestion.windows_adapter import convert_windows_csv  # noqa: E402


def main() -> None:
    if len(sys.argv) not in (3, 4):
        raise SystemExit("Usage: python scripts\\convert_windows_logs.py <input.csv> <output.csv> [offset]")
    source = Path(sys.argv[1])
    target = Path(sys.argv[2])
    offset = int(sys.argv[3]) if len(sys.argv) == 4 else 330
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(convert_windows_csv(source.read_bytes(), utc_offset_minutes=offset))
    print(f"Converted to {target}")


if __name__ == "__main__":
    main()