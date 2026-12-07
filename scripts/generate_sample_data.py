"""Generate the three synthetic datasets (normal / attack / mixed).

Deterministic: seed 42, same output every run. Writes data/*.json.
Run from the project root:  python scripts/generate_sample_data.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.telemetry import events_to_json, generate  # noqa: E402


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    for scenario in ("normal", "attack", "mixed"):
        events = generate(scenario, seed=42)
        out = root / "data" / f"{scenario}.json"
        out.write_text(events_to_json(events), encoding="utf-8")
        print(f"{scenario}: {len(events)} events -> {out}")


if __name__ == "__main__":
    main()
