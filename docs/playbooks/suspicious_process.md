# Playbook: Suspicious Process Execution (EXAMPLE — lab only)

- **Rule:** `suspicious_process`
- **MITRE ATT&CK:** T1059.001 — PowerShell; also covers rundll32 / mshta / certutil / regsvr32 abuse
- **Severity:** Critical for encoded PowerShell (`-enc`); High otherwise

## Trigger

A process event whose command line matches a suspicious pattern: `powershell -enc`,
`rundll32 ... javascript:`, `mshta http(s)://...`, `certutil -urlcache`, or
`regsvr32 /s /i:http...`.

## Investigation steps

1. Read the full command line in the alert evidence. Decode any `-enc` payload
   (base64, UTF-16LE) in a safe, isolated way — never run it.
2. Identify the parent process. A user shell (`explorer.exe`) launching encoded
   PowerShell is more suspicious than an admin script doing the same.
3. Check what the process did next on the same host: child processes, files
   written, network connections (use the correlated timeline in the dashboard).
4. Check whether the same user / host has other alerts (credential dumping,
   beaconing, lateral movement) — one alert is a clue, several are a chain.
5. Check whether the command line or hash appears on other hosts in the dataset.

## Evidence to collect

- Full command line and parent process
- Process start time, host, user
- Child processes and files written by the process
- Network connections opened within 10 minutes of the process start
- The decoded (not executed) payload, if it can be decoded safely

## Escalation criteria

Escalate to the SOC lead / incident response if ANY of these hold:

- The payload downloads or executes a remote file
- The host also shows credential dumping, lateral movement, or beaconing
- The same pattern appears on more than one host
- The user is privileged (admin / service account)

## Containment actions (need documented approval — an analyst may NOT do these alone)

- Isolate the host from the network
- Kill the suspicious process tree
- Disable the affected user account
- Block the remote URL / IP at the perimeter

## Closure criteria

- Disposition recorded (True Positive / False Positive / Benign) with a note
- If False Positive: the legitimate use is documented (e.g. an admin script)
  so the same alert can be tuned, not just closed
- If True Positive: escalated, case record completed, follow-up owner named
