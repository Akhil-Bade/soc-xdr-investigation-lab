# Resume — SOC Operations & XDR Investigation Lab

Project 7. Synthetic lab — all data invented, no real systems. This is
NOT Cortex XDR / CrowdStrike / SentinelOne, and claims no experience
with those products.

## Bullets (7)

- Built a SOC Operations & XDR Investigation Lab in Python (Streamlit,
  SQLite, pandas, Plotly, pytest) that simulates XDR-style endpoint
  investigation on synthetic telemetry, modelled on a SOC/XDR job
  description — alert triage, endpoint investigation, correlation,
  case records, escalation, and shift handoffs
- Wrote a deterministic synthetic telemetry generator (seed 42) covering
  endpoint, identity, network, and cloud sources, with three datasets:
  a normal day (50 events, 0 alerts), an attack day (23 events,
  8 alerts), and a mixed day (65 events, 6 alerts)
- Implemented 6 MITRE ATT&CK-mapped detection rules with documented
  thresholds: suspicious process T1059.001, credential dumping T1003.001,
  lateral movement T1021.002, beaconing T1071.001, known-bad hash T1105,
  privilege escalation T1068
- Built a triage queue with an enforced state machine (New → In
  Progress → Escalated → Closed), dispositions (True Positive / False
  Positive / Benign / Escalate), evidence notes, and a control that
  refuses escalation before analyst review
- Built a correlation module that joins endpoint, identity, network, and
  cloud events into one time-ordered investigation timeline per host /
  user / IP, with pivot indicators (IPs, processes, hashes, related hosts)
- Wrote 6 example playbooks (one per detection rule) with trigger,
  investigation steps, evidence to collect, escalation criteria,
  containment actions requiring documented approval, and closure criteria
- Wrote 88 pytest tests covering every rule (trigger, non-trigger, and
  boundary cases), triage transitions, correlation ordering, case and
  handoff reports, and CLI exit codes (0/1/2); all 88 pass, and a
  Streamlit smoke test returns HTTP 200
