# Interview prep — SOC Operations & XDR Investigation Lab

## Resume bullet

Built a SOC Operations & XDR Investigation Lab in Python that simulates
XDR-style endpoint investigation on synthetic telemetry: 6 MITRE
ATT&CK-mapped detection rules, a triage queue with enforced status
transitions and dispositions, endpoint/identity/network/cloud
correlation into one investigation timeline, case records, escalation
procedures, and shift handoff reports — 88 pytest tests passing, with a
Streamlit dashboard and CLI (exit codes 0/1/2). Synthetic data only;
not Cortex XDR / CrowdStrike / SentinelOne, and no claim of experience
with those products.

## GitHub description

SOC Operations & XDR Investigation Lab — simulated XDR-style endpoint
investigation on synthetic telemetry: MITRE-mapped detection rules,
alert triage, correlation, case records, escalation playbooks and shift
handoffs. Python, Streamlit, SQLite, pytest. Lab only: not Cortex XDR.

## 2-minute walkthrough

"I built this from a SOC job description to practise the analyst
workflow. It starts with synthetic telemetry — I generate three
datasets with a seeded generator: a normal day, an attack day, and a
mixed day. The detection engine runs six rules mapped to MITRE ATT&CK:
encoded PowerShell, LSASS credential dumping, lateral movement over
SMB and WinRM, beaconing, a known-bad hash, and privilege escalation.
The attack dataset fires 8 alerts, 3 Critical and 5 High, and the
normal dataset fires none. Alerts go into a triage queue where I
enforce valid status transitions — you can't escalate an alert you
haven't reviewed — and record a disposition. The correlation module
builds one timeline per host across endpoint, identity, network and
cloud events, so the investigation reads as a chain instead of
separate log lines. Then I write the case record and generate the
shift handoff. There are 88 tests, and the docs include six example
playbooks, one per rule. Everything is synthetic and labelled as a
simulation — it's not Cortex XDR, and I don't claim experience with
those products."

## 5-minute walkthrough

The 2-minute version, plus:

"The attack scenario is a chain on one host, WS-014: encoded
PowerShell, then rundll32 and mshta fetching a remote HTA, a dropped
binary matching the synthetic known-bad hash list, that binary running
at SYSTEM integrity with a Run-key for persistence, LSASS credential
dumping, lateral movement to five hosts over SMB and WinRM, and then
beaconing to an external IP every 60 seconds. Each step is a detection
rule, and the rules are deliberately thresholded — lateral movement
needs three distinct hosts because one SMB connection to a file server
is normal work, and beaconing needs five connections with low jitter
because human browsing is irregular. I tested those boundaries: two
hosts is no alert, three is High, six is Critical; four beacons is no
alert, five fires. The triage state machine is the part I'm most
pleased with: disposing a New alert as True Positive is refused,
because escalation has to be a reviewed decision. The CLI exits 0, 1
or 2 so it can be scripted, and the Streamlit dashboard shows the
queue, the correlated timeline for an alert, and generates the handoff.
Two bugs the tests caught: wrong placeholder counts in the SQLite
inserts, and the mixed dataset keeping eight beacons instead of six."

## 10-minute walkthrough

The 5-minute version, plus a live demo:

1. `python cli.py data/attack.json` — show the 8 alerts and exit code 1.
2. `python cli.py data/normal.json` — 0 alerts, exit 0.
3. Open `src/detection.py` — walk through the beaconing rule (gap and
   jitter logic) and the lateral movement thresholds.
4. Open `src/triage.py` — show the transition table and the rule that
   escalation requires review.
5. `streamlit run app.py` — queue filters, alert detail with the
   correlated timeline, playbook viewer, handoff generator.
6. Show a playbook (`docs/playbooks/credential_dumping.md`) and explain
   the escalation criteria and the approval boundary for containment.
7. `python -m pytest -q` — 88 tests passing.

## Q&A (25)

**1. What is XDR, and how is this lab different from a real XDR product?**
XDR collects and correlates telemetry across endpoints, network,
identity and cloud into one detection and investigation surface. This
lab simulates that workflow on invented data with six hand-written
rules — it has no real agent, no live telemetry, and far less coverage
than a product like Cortex XDR. It models the analyst workflow, not
the product.

**2. XDR vs EDR vs SIEM?**
EDR is endpoint-focused: detection and response on hosts. XDR extends
that correlation across endpoint, network, identity and cloud. A SIEM
is broader still: it collects logs from everything for retention,
search and compliance, and is usually slower and less
endpoint-deep than XDR. They overlap and are often used together —
in my Splunk project I built the SIEM side of the same kind of lab.

**3. Why did the normal dataset produce zero alerts?**
Because the rules are thresholded against normal behaviour: one SMB
connection to a file server, benign PowerShell, irregular browsing.
If the normal day fired alerts, the thresholds would be wrong.

**4. How do you decide an alert's severity?**
By impact and confidence: credential dumping and a known-bad hash are
Critical because they mean compromise is likely and credentials may
already be exposed. Lateral movement and beaconing are High — serious,
but they need confirmation that the movement succeeded or the beacon
is malicious. Encoded PowerShell is Critical because encoding is a
deliberate evasion step.

**5. What is MITRE ATT&CK, and why map rules to it?**
ATT&CK is a catalogue of adversary tactics and techniques. Mapping a
rule to a technique (e.g. T1003.001 for LSASS dumping) gives every
alert a shared vocabulary, so analysts, playbooks and reports all
describe the same behaviour the same way.

**6. Walk me through triaging the credential dumping alert.**
Read the evidence, confirm which process touched LSASS and who ran it,
look at the minutes before (how did code get on the host?) and after
(was anything done with the credentials?), check other hosts for the
same user, then disposition it — and because it's Critical, escalate
to IR rather than closing it myself.

**7. What does "True Positive" vs "False Positive" vs "Benign" mean here?**
True Positive: the alert is real malicious activity. False Positive:
the rule fired on legitimate activity (e.g. an admin script). Benign:
the activity is real and correctly detected, but not a threat (e.g. a
known updater beaconing). The distinction matters because false
positives get tuned, benign ones get documented, and true positives
get escalated.

**8. Why can't you escalate an alert straight from New?**
Because escalation is a reviewed decision. Moving it to In Progress
first forces an analyst to look at the evidence and write a note. In
a real SOC, escalating without review floods the IR team with noise.

**9. What is beaconing, and how does your rule detect it?**
Beaconing is a compromised host checking in with its controller at
regular intervals. My rule needs ≥ 5 connections to one external IP,
gaps of 30–600 seconds, and low jitter (stddev/mean < 0.20). The
attack data beacons exactly every 60 seconds, jitter 0.00; normal
browsing is irregular and fails the gap/jitter checks.

**10. How do you scope an investigation?**
Start from the alert's host, user and destination IP, pull every event
matching those into one timeline, then pivot: which other hosts talked
to the same IP, which other users were on the host, which processes
and hashes appear. The scope is the set of hosts, users and IPs the
evidence touches — and I record what was checked, not just what was found.

**11. What evidence would you collect for lateral movement?**
Source host and user, the full list of target hosts and ports,
timestamps, logons on each target around those times, whether the
account is privileged, and whether any target shows its own alert.

**12. When do you escalate vs handle it yourself?**
I escalate when the impact is beyond my authority or the activity is
confirmed malicious: Critical alerts, multi-host spread, privileged
accounts involved, or anything needing containment. Containment itself
needs documented approval — an analyst doesn't isolate hosts alone.

**13. What goes into a shift handoff?**
Open alerts with severity, status and analyst; open cases with their
follow-up; watch items — escalated cases awaiting a response, and any
alert still in New, which is overdue for triage.

**14. What is LSASS, and why do attackers target it?**
LSASS (Local Security Authority Subsystem Service) holds credentials
in memory on Windows — password hashes, Kerberos tickets. Dumping it
gives an attacker credentials to reuse elsewhere, which is why
T1003.001 is Critical in this lab.

**15. What are LOLBins?**
Living-off-the-land binaries — legitimate Windows tools attackers
abuse: powershell.exe, rundll32.exe, mshta.exe, certutil.exe. My
suspicious-process rule looks for the abusive patterns (encoded
commands, remote payloads), not the binaries themselves, because
blocking the binaries would break normal work.

**16. How is this different from your SIEM project?**
The SIEM project is about log aggregation, SPL searches, dashboards
and alerts across all five of my earlier labs. This one is about the
analyst workflow on endpoint telemetry: triage, investigation,
correlation, cases and handoffs. They complement each other.

**17. What would you do differently with real data?**
Baseline normal behaviour per host and user instead of fixed
thresholds, add threat-intelligence lookups for hashes and IPs, handle
alert volume and deduplication, and tune constantly from dispositions —
the false positives are where the real work is.

**18. How did you test the detection thresholds?**
Boundary tests for each rule: lateral movement at 2/3/6 hosts,
beaconing at 4/5 connections, irregular timing, gaps too short,
benign PowerShell vs encoded PowerShell. Each rule has trigger,
non-trigger and boundary cases.

**19. What is a case record, and why keep one?**
A case is the durable record of an investigation: linked alerts,
summary, evidence, actions, escalation and follow-up. It is what the
next analyst, the SOC lead, and the client read — the alert queue is
for triage, the case is for the story.

**20. What is privilege escalation in this scenario?**
An untrusted binary in a temp folder running at SYSTEM integrity
after being launched from a user process. The user didn't have SYSTEM
privilege; the process gained it. That's T1068, and it matters because
everything after it — dumping credentials, persistence — depends on it.

**21. How do you avoid false positives from admin activity?**
Narrow patterns (encoded PowerShell, not all PowerShell), thresholds
that exclude normal work (one SMB connection is fine, three is not),
and a tuning loop: false positives get documented with the legitimate
use so the rule can be adjusted rather than ignored.

**22. What is the difference between an alert and an incident?**
An alert is a single detection. An incident is a confirmed, scoped
event made of several alerts — in this lab, the 8 alerts on WS-014
together are one incident, and the case record is where that is stated.

**23. How would you explain this alert to a non-technical client?**
In plain language, with impact first: "A workstation ran a hidden
command, stole saved login details, and tried to spread to five other
computers. We've isolated it and are resetting the affected logins."
No jargon, no MITRE IDs, until they ask for detail.

**24. What did you learn building this?**
That detection is the easy part and triage is the hard part — deciding
what is real, what can wait, and what must be escalated, with the
evidence written down so the next person can trust the decision.

**25. What would you build next?**
More rules (exfiltration, scheduled-task persistence), a noisier
normal dataset to exercise false positives, durable cases in the
dashboard, and SPL equivalents of these rules in my Splunk lab so the
same scenario can be investigated in a real SIEM.
