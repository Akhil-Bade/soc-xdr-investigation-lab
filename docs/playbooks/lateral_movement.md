# Playbook: Lateral Movement (EXAMPLE — lab only)

- **Rule:** `lateral_movement`
- **MITRE ATT&CK:** T1021.002 — Remote Services: SMB/Windows Admin Shares
- **Severity:** High (3–5 distinct target hosts); Critical (6+)

## Trigger

One host opening SMB (port 445) / WinRM (port 5985) connections to
3 or more distinct internal hosts in the dataset.

## Investigation steps

1. List every target host and the ports used. A spread across many hosts in
   a short window is the signal; one connection to the file server is normal.
2. Check the source host first: does it already have alerts (suspicious
   process, credential dumping)? Lateral movement is usually step two.
3. Check each target host for new logons, new processes, or alerts of its
   own — the movement may already have succeeded somewhere.
4. Check the account used: was it the same user, and is that user supposed
   to administer those hosts?
5. Map the blast radius: which hosts were touched, and which were not.

## Evidence to collect

- Source host, user, and the full list of target hosts and ports
- Timestamps of the first and last connection
- Logons on each target host around those times
- Any alerts on the source or target hosts
- Whether the account is an admin account and whether the access was expected

## Escalation criteria

Escalate to the SOC lead / IR if ANY of these hold:

- 6 or more target hosts (Critical)
- Any target host shows its own alert or a suspicious logon
- The account used is privileged or a service account
- Movement continues after the source host was flagged

## Containment actions (need documented approval)

- Isolate the source host
- Block SMB/WinRM from the source host
- Disable the account used for the movement
- Isolate any target host that shows follow-on activity

## Closure criteria

- Every target host checked and listed as clean or compromised
- Disposition recorded with a note
- If True Positive: escalated with the full host list in the case record
- Follow-up: re-check target hosts at the next shift handoff
