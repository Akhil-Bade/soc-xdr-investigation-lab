# Architecture

![Architecture diagram](architecture.png)

## Pipeline

```
synthetic telemetry (seed 42)
        │
        ▼
  datasets (JSON) ── normal / attack / mixed
        │
        ▼
  detection engine (src/detection.py, 6 rules)
        │
        ├─► triage queue (src/triage.py)
        ├─► correlation (src/correlation.py) ──► one timeline per host/user/IP
        └─► SQLite store (src/database.py)
                      │
                      ▼
        CLI (exit 0/1/2)      Streamlit dashboard (app.py)
        reports (JSON/MD)     cases / playbooks / handoffs
```

## Modules

| Module | Responsibility |
|--------|---------------|
| `src/models.py` | Dataclasses (Alert, EndpointEvent, Case, Playbook), severity ranking, rule catalogue with MITRE IDs, valid triage transitions |
| `src/telemetry.py` | Deterministic synthetic generator (seed 42) for the three scenarios |
| `src/detection.py` | Six detection rules; `detect_all` sorts by severity and numbers alerts ALT-001… |
| `src/triage.py` | Triage queue, status transitions, dispositions, severity assessment |
| `src/correlation.py` | Time-ordered investigation timeline, scope summary, pivot indicators |
| `src/reports.py` | Case report, shift handoff, console/JSON/Markdown output |
| `src/database.py` | SQLite storage for events, alerts, cases |
| `cli.py` | Command-line entry point (exit codes 0/1/2) |
| `app.py` | Streamlit dashboard |

## Data model

- **EndpointEvent** — one telemetry event: timestamp, host, user, source
  (endpoint / identity / network / cloud), event type (process / file /
  network / registry / logon / cloud_logon), process + command line,
  file hash + path, destination IP/port, registry key, integrity level.
- **Alert** — one rule hit: rule, severity, MITRE technique, host/user,
  evidence text, event count, time window, triage status, disposition,
  analyst, notes.
- **Case** — a SOC case record: linked alerts, summary, evidence,
  actions, escalation, follow-up.
- **Playbook** — an example lab playbook per rule (trigger, steps,
  evidence, escalation criteria, containment, closure).

## Design decisions

- **Deterministic data (seed 42).** The same command always produces the
  same datasets and the same alerts, so results are reproducible and
  testable. Real SOC data is messy; this lab trades realism for
  reproducibility on purpose, and says so.
- **One alert per (host, rule) for aggregate rules** (credential dumping,
  lateral movement, beaconing, privilege escalation, known-bad hash) so
  the queue stays readable; suspicious process raises one alert per
  event because each command line is its own piece of evidence.
- **Severity is computed in one place per rule** and mirrored by
  `assess_severity` in triage, so the dashboard and the queue agree.
- **Escalation requires review.** Disposing a New alert as True Positive
  or Escalate is refused — an analyst must move it to In Progress first.
  That models the real control that escalation is a reviewed decision,
  not a reflex.
- **No authentication in the lab dashboard.** Auth lives in the
  SecureGRC project; this app is a lab demo and says so on screen.
