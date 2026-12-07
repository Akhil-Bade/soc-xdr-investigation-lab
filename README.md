# SOC Operations & XDR Investigation Lab

A Python lab that models the day-to-day work of a SOC analyst on
**simulated XDR-style endpoint telemetry**: alert triage, endpoint
investigation, correlating endpoint + identity + network + cloud
telemetry, case records, escalation, and shift handoffs.

**This is NOT Palo Alto Cortex XDR, CrowdStrike, or SentinelOne, and it
does not claim hands-on experience with those products.** There is no
real EDR agent here, no live capture, and no real incident. The telemetry
is invented (seeded, deterministic), and the lab simulates the
*workflow* those tools support — the same workflow described in the
Deloitte Project Security Engineer II (SOC/XDR) job description this
project was built around. Every doc in this repo says so.

## Why I built this

I am transitioning into cybersecurity. SOC alert triage kept coming up
in the roles I was looking at — how an analyst decides whether an alert
is real, how they scope an investigation across endpoint, identity,
network and cloud data, when they escalate, and how they hand work to
the next shift. I wanted hands-on practice with that workflow, not just
the theory, so I built a small SOC lab myself: generate synthetic
telemetry, run detection rules over it, triage the alerts, correlate
everything into one timeline per host, and write up the case and the
handoff. I used AI as a tutor / pair-programmer to help me write and
debug the code, and I ran it, tested it, and can walk through every
file live. I am still a beginner, and this project is how I am learning
the workflow: telemetry → detect → triage → correlate → case → handoff.

I do not claim any prior security job, degree, or experience I do not
have. This project is the evidence of what I *can* do now.

## What it does

- Generates three synthetic datasets (seed 42, reproducible):
  `data/normal.json` (50 events, 0 alerts), `data/attack.json`
  (23 events, 8 alerts), `data/mixed.json` (65 events, 6 alerts)
- Runs six MITRE ATT&CK-mapped detection rules (`src/detection.py`):
  - **Suspicious process** — T1059.001 (PowerShell `-enc`, rundll32, mshta, certutil, regsvr32)
  - **Credential dumping** — T1003.001 (LSASS access)
  - **Lateral movement** — T1021.002 (SMB/WinRM to 3+ hosts)
  - **Beaconing** — T1071.001 (regular-interval C2-style callbacks)
  - **Known-bad file hash** — T1105
  - **Privilege escalation** — T1068 (SYSTEM integrity from a user process)
- Triage queue (`src/triage.py`): statuses New → In Progress → Escalated →
  Closed, dispositions (True Positive / False Positive / Benign / Escalate),
  evidence notes, and enforced valid transitions — escalation from New is
  refused, because an analyst must review before escalating
- Correlation (`src/correlation.py`): one time-ordered investigation
  timeline per host / user / IP across endpoint, identity, network and
  cloud sources, with indicators to pivot on
- Case records and shift handoff reports (`src/reports.py`), in Markdown
  and JSON; the CLI exits 0 (no alerts), 1 (alerts found), or 2 (error)
- Streamlit dashboard (`app.py`): KPIs, alert queue with filters, alert
  detail with correlated timeline, case management, playbook viewer,
  shift handoff generator. No login in this lab app — authentication
  lives in my SecureGRC project.
- Six example playbooks (`docs/playbooks/`), one per detection rule, each
  with trigger, investigation steps, evidence to collect, escalation
  criteria, containment actions (which need documented approval), and
  closure criteria

## Attack scenario (synthetic, on host WS-014 / user jdoe)

Encoded PowerShell → remote HTA via mshta → known-bad binary dropped →
SYSTEM-integrity execution + Run-key persistence → LSASS credential
dumping → SMB/WinRM lateral movement to 5 hosts → 60-second beaconing
to 185.220.101.47. Every step is an invented event in `data/attack.json`.

## Quick start

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
python scripts/generate_sample_data.py
python cli.py data/attack.json
streamlit run app.py
```

See [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Results (real runs, 7 December 2026)

| Dataset | Events | Alerts | Critical | High |
|---------|--------|--------|----------|------|
| normal  | 50     | 0      | 0        | 0    |
| attack  | 23     | 8      | 3        | 5    |
| mixed   | 65     | 6      | 2        | 4    |

- pytest: **88 passed in 0.90s**
- Streamlit smoke test: HTTP 200

Full outputs: [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## Layout

```
cli.py / app.py            CLI and Streamlit dashboard
src/                       models, telemetry, detection, triage,
                           correlation, reports, database
scripts/                   generate_sample_data.py, make_diagrams.py
data/                      normal.json, attack.json, mixed.json
tests/                     88 pytest tests
docs/                      architecture, install, technical, test docs,
                           limitations, future, ownership, interview prep,
                           resume, LinkedIn, playbooks/
```

## Limitations

Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before judging this
project: simulated telemetry, no real EDR agent, no live data, no
authentication in the lab dashboard, and no claim of Cortex XDR /
CrowdStrike / SentinelOne experience.
