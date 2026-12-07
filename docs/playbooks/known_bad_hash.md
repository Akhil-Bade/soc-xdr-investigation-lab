# Playbook: Known-Bad File Hash (EXAMPLE — lab only)

- **Rule:** `known_bad_hash`
- **MITRE ATT&CK:** T1105 — Ingress Tool Transfer
- **Severity:** Critical

## Trigger

A file event whose SHA-256 hash is on the synthetic known-bad hash list
used by this lab.

## Investigation steps

1. Identify the file: path, hash, the process that wrote or ran it, host,
   user, and time.
2. Trace the file's origin: which process or download brought it in
   (suspicious process? mshta? browser?).
3. Check what the file did after landing: child processes, registry
   persistence, network connections.
4. Search the whole dataset for the same hash on other hosts — one hit may
   be the start of a wider infection.
5. Check the file's reputation in a real environment (threat intelligence
   lookup); in this lab the list itself is the source of truth.

## Evidence to collect

- File path, SHA-256, host, user, timestamp
- The process that created / executed the file and its parent
- Child processes, persistence mechanisms, and network connections after
  the file appeared
- Other hosts with the same hash

## Escalation criteria

Escalate immediately (Critical alert):

- The file executed (not just downloaded)
- The same hash appears on more than one host
- The file shows persistence or network activity

## Containment actions (need documented approval)

- Isolate the host
- Quarantine / delete the file (in a real environment, preserve a copy
  for analysis first)
- Block the hash at the endpoint tool
- Kill any process running from the file

## Closure criteria

- Disposition recorded with the hash and file path
- Escalation recorded with a case number
- All hosts checked for the hash; results listed in the case
- Follow-up: confirm the file is removed and the host is clean
