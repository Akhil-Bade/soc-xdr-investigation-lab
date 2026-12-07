# LinkedIn — SOC Operations & XDR Investigation Lab

## Post

Built my seventh portfolio lab: a SOC Operations & XDR Investigation
Lab. It simulates the analyst workflow from a SOC/XDR job description
— alert triage, endpoint investigation, correlating endpoint, identity,
network and cloud telemetry into one timeline, case records, escalation,
and shift handoffs — on synthetic data I generate with a seeded
generator.

6 MITRE ATT&CK-mapped detection rules, an enforced triage state machine
(you can't escalate an alert you haven't reviewed), 6 example playbooks,
88 pytest tests passing, and a Streamlit dashboard. The attack scenario
runs encoded PowerShell → credential dumping → lateral movement →
beaconing on one host, and the normal day fires zero alerts.

Clear labelling matters to me: this simulates XDR-style investigation.
It is not Cortex XDR, CrowdStrike or SentinelOne, and I don't claim
experience with those products — the lab is the evidence of what I can
do now, while I keep learning.

GitHub: https://github.com/Akhil-DSec/soc-xdr-investigation-lab

#CyberSecurity #SOC #XDR #MITRE #Python #CareerChange

## Portfolio entry

**SOC Operations & XDR Investigation Lab** — Python, Streamlit, SQLite,
pytest. Simulated XDR-style endpoint investigation on synthetic
telemetry: 6 MITRE ATT&CK-mapped detection rules, triage queue with
enforced transitions and dispositions, endpoint/identity/network/cloud
correlation, case records, escalation playbooks, shift handoff reports.
88 tests passing. Lab only — not Cortex XDR / CrowdStrike / SentinelOne.
