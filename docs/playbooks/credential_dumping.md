# Playbook: Credential Dumping Pattern (EXAMPLE — lab only)

- **Rule:** `credential_dumping`
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory
- **Severity:** Critical

## Trigger

A process event showing LSASS access: a known dumping tool name
(`mimikatz.exe`, `sekurlsa.exe`, `procdump.exe`, `lsassy.exe`) or a
command line mentioning `sekurlsa::` / `lsass` / credential dumping.

## Investigation steps

1. Confirm which process accessed LSASS and which user ran it. A SYSTEM
   process launched from a user shell is a strong signal.
2. Check the minutes before the dump: how did the attacker get code running
   on the host (suspicious process? known-bad hash?).
3. Check the minutes after: lateral movement attempts, new logons, or
   beaconing — dumped credentials are usually used quickly.
4. List every account that logged on to this host recently; assume any
   credential present in memory at dump time is compromised until proven
   otherwise (in a real incident — in this lab, list the affected lab users).
5. Correlate identity telemetry: unusual logons by the affected user on
   other hosts.

## Evidence to collect

- Dumping process name, command line, parent process, integrity level
- Host, user, and exact timestamps
- The process chain that led to the dump (correlated timeline)
- Accounts logged on to the host around the dump time
- Any lateral movement or new logons that followed

## Escalation criteria

Escalate immediately (this is a Critical alert):

- Any confirmed LSASS access by a non-admin tool
- Dumped credentials used on another host
- A privileged account (admin / service) was on the host at the time

## Containment actions (need documented approval)

- Isolate the host
- Force password resets for affected accounts (in a real environment)
- Disable the affected user account
- Revoke active sessions for the affected accounts

## Closure criteria

- Disposition recorded with a note
- Escalation to IR recorded with a case number
- Affected accounts listed in the case record with a reset / review plan
- Follow-up owner and date named in the case
