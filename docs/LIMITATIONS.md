# Limitations

Read this before judging the project — these are deliberate limits,
not oversights.

## Not a real XDR product

- This lab **simulates XDR-style endpoint telemetry**. It is NOT Palo
  Alto Cortex XDR, CrowdStrike, or SentinelOne, and it does not claim
  hands-on experience with any of them. The detection rules model the
  *kind* of behaviour those tools surface; they are not those tools.
- There is **no real EDR agent**, no live endpoint, no live capture,
  and no real network traffic. All telemetry is invented in
  `src/telemetry.py` (seed 42).

## Synthetic data only

- Hostnames (WS-001…WS-014), users (jdoe, asmith, …), IPs
  (10.0.4.x, 185.220.101.47) and hashes are invented. The "known-bad"
  hash list is a synthetic list written for the lab; the hashes do not
  correspond to real malware.
- The attack scenario is a scripted chain of 23 events. Real attacks
  are noisier, and real detection needs far more tuning — especially
  around false positives, which this lab barely exercises (the normal
  dataset is deliberately clean).

## Detection limits

- Six rules with fixed thresholds. No behavioural baselining, no
  machine learning, no threat-intelligence feed, no hash reputation
  lookup.
- Beaconing detection needs at least 5 connections and a regular
  rhythm; slow or jittered beacons would be missed. Lateral movement
  only looks at SMB/WinRM to internal hosts.
- The lab does not model alert volume, deduplication at scale, or
  analyst workload — the queue has 8 alerts, a real SOC has thousands.

## Dashboard limits

- **No login / authentication in the Streamlit app.** Auth lives in my
  SecureGRC project; this lab app is a demo and says so on screen. Do
  not put real data behind it.
- Case management in the dashboard is session-only; durable case
  storage is via the CLI + SQLite (`--db`), not the dashboard.
- No Streamlit dashboard screenshot is included: this machine is
  headless, so I did not fake one. Take one on your own machine with
  `streamlit run app.py` if you need it for a portfolio.

## What was NOT tested here

- Nothing was run against a real Splunk, SIEM, or EDR instance.
- The playbooks are EXAMPLES for a lab; they are not approved
  procedures for any real organisation, and containment actions in
  them require documented approval that this lab cannot grant.
