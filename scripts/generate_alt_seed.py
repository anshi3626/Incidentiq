"""Generates a second synthetic dataset with a different seed, into its own folder.

Run from the project root:
    python scripts\\generate_alt_seed.py 7

Output goes to data\\synthetic_seed7\\. The main data\\synthetic folder is not touched.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "generate_synthetic_data.py"


def main() -> None:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        raise SystemExit("Usage: python scripts\\generate_alt_seed.py <seed-number>")
    seed = int(sys.argv[1])

    spec = importlib.util.spec_from_file_location("generator", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    sys.modules["generator"] = module  # dataclasses needs the module registered before it runs
    spec.loader.exec_module(module)

    module.SEED = seed
    module.OUTPUT_DIR = ROOT / "data" / f"synthetic_seed{seed}"
    module.main()


if __name__ == "__main__":
    main()