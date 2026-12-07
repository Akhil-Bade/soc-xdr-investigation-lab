"""Build the architecture diagram and charts from a real run.

Reads data/*.json, runs detection, and writes:
- docs/architecture.png  (matplotlib flow diagram)
- docs/screenshots/alerts-by-severity.png
- docs/screenshots/alerts-by-technique.png

Run from the project root:  python scripts/make_diagrams.py
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch  # noqa: E402

from src.detection import detect_all  # noqa: E402
from src.telemetry import events_from_json  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SEVERITY_COLOURS = {"Critical": "#b91c1c", "High": "#ea580c",
                    "Medium": "#ca8a04", "Low": "#2563eb"}


def _box(ax, x, y, w, h, text, colour="#e0e7ff", edge="#3730a3"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.05",
                                facecolor=colour, edgecolor=edge, linewidth=1.5))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=9, wrap=True)


def _arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="->",
                                 mutation_scale=14, color="#334155", linewidth=1.4))


def architecture():
    fig, ax = plt.subplots(figsize=(11, 6.5))
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.5)
    ax.axis("off")
    ax.set_title("SOC Operations & XDR Investigation Lab — architecture\n"
                 "(simulated XDR-style telemetry; synthetic data only, no real EDR agent)",
                 fontsize=12, fontweight="bold", pad=14)
    _box(ax, 0.3, 4.6, 2.2, 1.2, "Synthetic telemetry\n(endpoint / identity /\nnetwork / cloud)", "#dbeafe")
    _box(ax, 0.3, 2.6, 2.2, 1.2, "Datasets (JSON)\nnormal / attack / mixed\nseed 42", "#dbeafe")
    _box(ax, 3.4, 4.6, 2.2, 1.2, "Detection engine\n6 rules, MITRE ATT&CK\nmapped", "#fef3c7", "#b45309")
    _box(ax, 3.4, 2.6, 2.2, 1.2, "SQLite store\n(events, alerts, cases)", "#dcfce7", "#15803d")
    _box(ax, 6.5, 4.6, 2.0, 1.2, "Triage queue\nstatus + disposition\n+ evidence notes", "#fce7f3", "#be185d")
    _box(ax, 6.5, 2.6, 2.0, 1.2, "Correlation\none timeline per\nhost / user / IP", "#fce7f3", "#be185d")
    _box(ax, 9.0, 4.6, 1.7, 1.2, "Streamlit\ndashboard\n+ case view", "#ede9fe")
    _box(ax, 9.0, 2.6, 1.7, 1.2, "Reports\ncase / handoff\nJSON + Markdown", "#ede9fe")
    _box(ax, 3.4, 0.6, 4.1, 1.2, "CLI  (exit codes 0 / 1 / 2)  •  pytest  •  playbooks (docs/playbooks/)",
         "#f1f5f9", "#475569")
    for x1, y1, x2, y2 in [(2.5, 5.2, 3.4, 5.2), (2.5, 3.2, 3.4, 3.2),
                          (5.6, 5.2, 6.5, 5.2), (5.6, 3.2, 6.5, 3.2),
                          (8.5, 5.2, 9.0, 5.2), (8.5, 3.2, 9.0, 3.2),
                          (4.5, 2.6, 4.5, 1.8)]:
        _arrow(ax, x1, y1, x2, y2)
    ax.text(5.5, 0.2, "Lab only: NOT Cortex XDR / CrowdStrike / SentinelOne. No live capture, no real EDR agent.",
            ha="center", fontsize=9, style="italic", color="#475569")
    out = ROOT / "docs" / "architecture.png"
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")


def charts():
    all_alerts = []
    for scenario in ("normal", "attack", "mixed"):
        events = events_from_json((ROOT / "data" / f"{scenario}.json").read_text())
        alerts = detect_all(events)
        all_alerts.extend(alerts)
        print(f"{scenario}: {len(alerts)} alerts")
    counts = Counter(a.severity for a in all_alerts)
    order = [s for s in ("Critical", "High", "Medium", "Low") if counts.get(s)]
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.bar(order, [counts[s] for s in order],
           color=[SEVERITY_COLOURS[s] for s in order])
    ax.set_title("Alerts by severity (attack + mixed datasets, real run)")
    ax.set_ylabel("Alerts")
    for i, s in enumerate(order):
        ax.text(i, counts[s] + 0.15, str(counts[s]), ha="center", fontweight="bold")
    fig.tight_layout()
    out = ROOT / "docs" / "screenshots" / "alerts-by-severity.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")

    tech = Counter(a.mitre_id for a in all_alerts)
    labels = sorted(tech)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.barh(labels, [tech[t] for t in labels], color="#3730a3")
    ax.set_title("Alerts by MITRE ATT&CK technique (attack + mixed datasets, real run)")
    ax.set_xlabel("Alerts")
    for i, t in enumerate(labels):
        ax.text(tech[t] + 0.1, i, str(tech[t]), va="center", fontweight="bold")
    fig.tight_layout()
    out = ROOT / "docs" / "screenshots" / "alerts-by-technique.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")


def main():
    architecture()
    charts()


if __name__ == "__main__":
    main()
