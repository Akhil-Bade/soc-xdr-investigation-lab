# Playbook: Beaconing / C2-like Traffic (EXAMPLE — lab only)

- **Rule:** `beaconing`
- **MITRE ATT&CK:** T1071.001 — Application Layer Protocol: Web Protocols
- **Severity:** High

## Trigger

5 or more network connections from one host to one external IP, spaced
30–600 seconds apart with low jitter (standard deviation / mean of the
gaps < 0.20) — a regular rhythm that looks like command-and-control
beaconing rather than human browsing.

## Investigation steps

1. Confirm the rhythm: list the connection times and gaps. Human browsing
   is irregular; beaconing is metronomic.
2. Identify the external IP and the process making the connections.
3. Check what ran on the host before the first beacon (suspicious process?
   known-bad hash?) — the beacon is usually the callback after infection.
4. Check whether other hosts beacon to the same IP (pivot on the IP).
5. Check the volume: small, regular connections are beacons; large
   transfers may be exfiltration instead (or as well).

## Evidence to collect

- Destination IP, port, process, host, user
- Connection timestamps and the gap pattern (interval, jitter)
- The process chain that started before the first beacon
- Other hosts contacting the same IP
- Data volume per connection, if available

## Escalation criteria

Escalate to the SOC lead / IR if ANY of these hold:

- The beaconing process is tied to a known-bad hash or a suspicious process
- More than one host beacons to the same IP
- The interval is very short (under 60 s) or the beaconing has run for hours
- The destination IP is on a threat list (in a real environment)

## Containment actions (need documented approval)

- Isolate the host
- Block the destination IP at the perimeter / proxy
- Kill the beaconing process tree
- Preserve the host for forensic review before re-imaging

## Closure criteria

- Disposition recorded with the interval and jitter noted
- If False Positive: the legitimate application (e.g. an updater with a
  regular check-in) is documented so the rule can be tuned
- If True Positive: escalated, destination IP recorded in the case, and
  other hosts checked for the same IP
