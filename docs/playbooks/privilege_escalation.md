# Playbook: Privilege Escalation Pattern (EXAMPLE — lab only)

- **Rule:** `privilege_escalation`
- **MITRE ATT&CK:** T1068 — Exploitation for Privilege Escalation
- **Severity:** High

## Trigger

A process event running at SYSTEM integrity whose parent is a normal
user process (`explorer.exe`, `cmd.exe`, `powershell.exe`) — an untrusted
binary reaching the highest local privilege from a user context.

## Investigation steps

1. Identify the escalated process, its path, and its parent. An unknown
   binary in a temp folder at SYSTEM integrity is a strong signal; a
   signed system tool is usually not.
2. Check how the process got there: what ran just before it (suspicious
   process? known-bad hash?).
3. Check what it did with the privilege: credential dumping, persistence
   (registry Run keys), lateral movement.
4. Check whether the same binary or parent chain appears on other hosts.
5. Check the account: was the user a local admin already, or did the
   process gain privilege the user did not have?

## Evidence to collect

- Process name, path, integrity level, parent process, host, user
- The process chain leading to the escalation
- Registry or scheduled-task persistence created afterwards
- Any credential dumping or lateral movement that followed

## Escalation criteria

Escalate to the SOC lead / IR if ANY of these hold:

- The escalated process is an unknown / unsigned binary
- Credential dumping or persistence followed the escalation
- The same pattern appears on more than one host

## Containment actions (need documented approval)

- Isolate the host
- Kill the escalated process tree
- Remove any persistence it created
- Disable the affected user account if credentials may be compromised

## Closure criteria

- Disposition recorded with the process path and integrity noted
- If False Positive: the legitimate admin tool is documented for tuning
- If True Positive: escalated, with the follow-on activity listed in the
  case record
