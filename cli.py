"""CLI for the SOC Operations & XDR Investigation Lab.

Usage:
    python cli.py data/attack.json [--db data/soc.db] [--json reports/attack.json]
              [--md reports/attack.md] [--rule beaconing] [--severity Critical]

Exit codes: 0 = no alerts found, 1 = alerts found, 2 = error
(missing file, unreadable input, ...).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src import database, reports  # noqa: E402
from src.detection import RULE_FUNCTIONS, detect_all  # noqa: E402
from src.telemetry import events_from_json  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="JSON file of synthetic telemetry events")
    parser.add_argument("--db", default=None, help="SQLite DB to store events/alerts")
    parser.add_argument("--json", default=None, help="Write alerts as JSON here")
    parser.add_argument("--md", default=None, help="Write alerts as Markdown here")
    parser.add_argument("--rule", default=None, help="Only run this detection rule")
    parser.add_argument("--severity", default=None,
                        help="Only show this severity (Critical/High/Medium/Low)")
    args = parser.parse_args(argv)

    path = Path(args.input)
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2
    try:
        events = events_from_json(path.read_text(encoding="utf-8"))
    except Exception as exc:  # unreadable / malformed JSON
        print(f"Error: could not parse {path}: {exc}", file=sys.stderr)
        return 2

    rules = [args.rule] if args.rule else None
    if rules and rules[0] not in RULE_FUNCTIONS:
        print(f"Error: unknown rule: {args.rule}", file=sys.stderr)
        return 2

    alerts = detect_all(events, rules=rules)
    if args.severity:
        alerts = [a for a in alerts if a.severity == args.severity]

    if args.db:
        conn = database.connect(args.db)
        database.store_events(conn, events)
        database.store_alerts(conn, alerts)
        conn.close()
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(reports.alerts_to_json(alerts), encoding="utf-8")
    if args.md:
        Path(args.md).parent.mkdir(parents=True, exist_ok=True)
        Path(args.md).write_text(
            reports.alerts_to_markdown(alerts, dataset_name=path.name),
            encoding="utf-8")

    print(f"Events analysed: {len(events)}")
    print(reports.console_summary(alerts))
    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
