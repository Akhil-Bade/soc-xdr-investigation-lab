# Development log

## 7 December 2026 — Project 7 built

Built from the Deloitte Project Security Engineer II (SOC/XDR) job
description: a SOC lab that demonstrates the JD's work — alert triage,
XDR-style endpoint investigation, correlation across endpoint / identity
/ network / cloud telemetry, case records, escalation, shift handoffs —
on synthetic data. Labelled everywhere as simulated, NOT Cortex XDR /
CrowdStrike / SentinelOne.

### What was built

- `src/models.py` — Alert, EndpointEvent, Case, Playbook; severity
  ranking; synthetic known-bad hash list; rule catalogue with MITRE IDs;
  valid triage transitions.
- `src/telemetry.py` — deterministic generator (seed 42): normal day
  (50 events, 5 hosts), attack day (23 events on WS-014 / jdoe, 6
  techniques), mixed day (65 events = normal + reduced attack chain).
- `src/detection.py` — 6 rules with documented thresholds.
- `src/triage.py` — TriageQueue, dispositions, enforced transitions.
- `src/correlation.py` — timeline builder, scope summary, pivots.
- `src/reports.py` — case report, shift handoff, JSON/Markdown/console.
- `src/database.py` — SQLite store for events, alerts, cases.
- `cli.py` — exit codes 0 / 1 / 2, filters by rule and severity.
- `app.py` — Streamlit dashboard (KPIs, queue, detail + timeline, cases,
  playbooks, handoff generator).
- `scripts/generate_sample_data.py`, `scripts/make_diagrams.py`.
- `docs/playbooks/` — 6 example playbooks, one per detection rule.
- 88 pytest tests.

### Bugs found while building (and fixed)

1. SQLite `INSERT` placeholder counts were wrong in all three store
   functions (events 16 placeholders for 17 values, alerts 17 for 18,
   cases 13 for 14) — caught by `test_database_round_trip` and
   `test_cli_writes_db`, fixed by counting placeholders against values.
2. Mixed dataset kept 8 beacons instead of the intended 6 (the keep-list
   in `_mixed_events` listed ATK-0022/ATK-0023 as well) — caught by the
   event-count test, fixed by trimming the keep-list to the first 6
   beacons. Mixed is now 65 events with 6 alerts, as designed.

### Verification (real runs, 7 December 2026)

- pytest: 88 passed in 0.90s (final run).
- CLI: normal → 0 alerts, exit 0; attack → 8 alerts (3 Critical, 5 High),
  exit 1; mixed → 6 alerts (2 Critical, 4 High), exit 1.
- Streamlit smoke test: HTTP 200 on port 8507, then killed.
- Diagrams generated from a real run: `docs/architecture.png`,
  `docs/screenshots/alerts-by-severity.png`,
  `docs/screenshots/alerts-by-technique.png`.
