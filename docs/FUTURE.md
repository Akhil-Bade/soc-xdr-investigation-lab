# Future work

Things I would add next, in rough priority order:

1. **More detection rules** — data exfiltration (large outbound
   transfer), persistence via scheduled tasks, and Office macro
   execution, each with its own example playbook.
2. **False-positive tuning** — an allowlist for known admin scripts and
   updaters, so the beaconing and suspicious-process rules can learn
   from dispositions instead of just closing alerts.
3. **Richer normal dataset** — a noisy normal day (updaters beaconing
   regularly, admins using PowerShell) to exercise false positives
   properly and to test tuning.
4. **Durable cases in the dashboard** — store cases in SQLite from the
   Streamlit app instead of session state, with case status changes
   reflected in the queue.
5. **Splunk integration** — forward the synthetic events to the Splunk
   lab index built in my splunk-siem-integration project and write SPL
   equivalents of the six detection rules, so the same scenario can be
   investigated in a real SIEM.
6. **Authentication for the dashboard** — reuse the approach from
   SecureGRC rather than leaving the lab app login-free.
7. **Alert ageing / SLA tracking** — flag alerts still in New after a
   configurable time, as a real SOC queue would.
8. **A second attack scenario** — e.g. phishing-led initial access
   (malicious document → macro → payload) to practise a different chain.
