"""Detection rules for the SOC Operations & XDR Investigation Lab.

Six rules, each with documented thresholds (see docs/TECHNICAL.md):

- suspicious_process:  a process event whose command line matches a
  known suspicious pattern (powershell -enc, rundll32 javascript:,
  mshta http, certutil -urlcache, regsvr32 /s /i:http) -> one alert per
  event; Critical for -enc, otherwise High.
- credential_dumping:  a process event whose command line / process
  name shows LSASS access (mimikatz, sekurlsa, lsass dump) -> Critical,
  one alert per host.
- lateral_movement:    one host opening SMB (445) / WinRM (5985)
  connections to >= 3 distinct internal hosts -> High; >= 6 -> Critical.
- beaconing:           >= 5 network connections from one host to one
  external IP, spaced 30-600 s apart with low jitter (stddev/mean of
  the gaps < 0.20) -> High.
- known_bad_hash:      a file event whose SHA-256 is on the synthetic
  known-bad list -> Critical, one alert per (host, hash).
- privilege_escalation: a process event running at SYSTEM integrity
  whose parent is a normal user process (explorer.exe / cmd.exe) ->
  High, one alert per host.

``detect_all`` numbers alerts ALT-001... in severity order.
"""

from __future__ import annotations

import re
import statistics
from collections import defaultdict
from datetime import datetime

from .models import Alert, KNOWN_BAD_HASHES, RULES, sort_alerts

SUSPICIOUS_PATTERNS = [
    (re.compile(r"powershell(\.exe)?\s+.*-enc(odedcommand)?\b", re.I), "Critical",
     "Encoded PowerShell command (-enc)"),
    (re.compile(r"rundll32(\.exe)?\s+.*javascript:", re.I), "High",
     "rundll32 executing a javascript payload"),
    (re.compile(r"mshta(\.exe)?\s+.*https?://", re.I), "High",
     "mshta fetching a remote HTA file"),
    (re.compile(r"certutil(\.exe)?\s+.*-urlcache", re.I), "High",
     "certutil downloading a remote file"),
    (re.compile(r"regsvr32(\.exe)?\s+.*/s\s+/i:https?://", re.I), "High",
     "regsvr32 fetching a remote script"),
]

DUMP_PROCESS_NAMES = {"mimikatz.exe", "sekurlsa.exe", "procdump.exe", "lsassy.exe"}
DUMP_CMD_PATTERNS = [
    re.compile(r"sekurlsa::", re.I),
    re.compile(r"lsass", re.I),
    re.compile(r"credential.*dump", re.I),
]

LATERAL_PORTS = {445, 5985}
LATERAL_HIGH_HOSTS = 3
LATERAL_CRITICAL_HOSTS = 6

BEACON_MIN_CONNECTIONS = 5
BEACON_MIN_GAP_S = 30
BEACON_MAX_GAP_S = 600
BEACON_MAX_JITTER = 0.20

USER_PARENTS = {"explorer.exe", "cmd.exe", "powershell.exe"}


def _alert(rule, severity, host, user, title, evidence, events, dst_ip=""):
    stamps = sorted(e.timestamp for e in events)
    return Alert(
        alert_id="",
        rule=rule,
        severity=severity,
        host=host,
        user=user,
        title=title,
        evidence=evidence,
        src_ip=events[0].host,
        dst_ip=dst_ip,
        event_count=len(events),
        first_seen=stamps[0] if stamps else "",
        last_seen=stamps[-1] if stamps else "",
    )


def detect_suspicious_process(events):
    alerts = []
    for ev in events:
        if ev.event_type != "process" or not ev.command_line:
            continue
        for pattern, severity, reason in SUSPICIOUS_PATTERNS:
            if pattern.search(ev.command_line):
                alerts.append(_alert(
                    "suspicious_process", severity, ev.host, ev.user,
                    f"Suspicious process: {ev.process_name} ({reason})",
                    f"{ev.process_name} ran on {ev.host} as {ev.user}: "
                    f"{ev.command_line!r}. {reason}. Parent: {ev.parent_process or 'unknown'}.",
                    [ev]))
                break  # one alert per event: first matching pattern wins
    return alerts


def detect_credential_dumping(events):
    alerts = []
    by_host = defaultdict(list)
    for ev in events:
        if ev.event_type != "process":
            continue
        hit = ev.process_name.lower() in DUMP_PROCESS_NAMES or any(
            p.search(ev.command_line or "") for p in DUMP_CMD_PATTERNS)
        if hit:
            by_host[(ev.host, ev.user)].append(ev)
    for (host, user), group in sorted(by_host.items()):
        procs = sorted({e.process_name for e in group})
        alerts.append(_alert(
            "credential_dumping", "Critical", host, user,
            f"Credential dumping pattern on {host}",
            f"{len(group)} process event(s) on {host} show LSASS credential "
            f"access: {', '.join(procs)}; e.g. {group[0].command_line!r}.",
            group))
    return alerts


def detect_lateral_movement(events):
    alerts = []
    by_host = defaultdict(list)
    for ev in events:
        if (ev.event_type == "network" and ev.dst_port in LATERAL_PORTS
                and ev.dst_ip.startswith("10.")):
            by_host[(ev.host, ev.user)].append(ev)
    for (host, user), group in sorted(by_host.items()):
        targets = sorted({e.dst_ip for e in group})
        if len(targets) >= LATERAL_CRITICAL_HOSTS:
            severity = "Critical"
        elif len(targets) >= LATERAL_HIGH_HOSTS:
            severity = "High"
        else:
            continue
        ports = sorted({e.dst_port for e in group})
        alerts.append(_alert(
            "lateral_movement", severity, host, user,
            f"Lateral movement: {len(targets)} hosts from {host}",
            f"{host} ({user}) opened SMB/WinRM connections to "
            f"{len(targets)} distinct internal hosts ({', '.join(targets)}) "
            f"on ports {ports} in {len(group)} connection(s).",
            group))
    return alerts


def detect_beaconing(events):
    alerts = []
    by_pair = defaultdict(list)
    for ev in events:
        if (ev.event_type == "network" and ev.dst_ip
                and not ev.dst_ip.startswith("10.")):
            by_pair[(ev.host, ev.user, ev.dst_ip)].append(ev)
    for (host, user, dst_ip), group in sorted(by_pair.items()):
        if len(group) < BEACON_MIN_CONNECTIONS:
            continue
        stamps = sorted(datetime.fromisoformat(e.timestamp) for e in group)
        gaps = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
        if not gaps:
            continue
        if not all(BEACON_MIN_GAP_S <= g <= BEACON_MAX_GAP_S for g in gaps):
            continue
        mean_gap = statistics.mean(gaps)
        jitter = (statistics.pstdev(gaps) / mean_gap) if mean_gap else 1.0
        if jitter > BEACON_MAX_JITTER:
            continue
        alerts.append(_alert(
            "beaconing", "High", host, user,
            f"Beaconing to {dst_ip} from {host}",
            f"{len(group)} connections from {host} to {dst_ip} at a regular "
            f"interval of ~{mean_gap:.0f} s (jitter {jitter:.2f}), "
            f"a pattern consistent with command-and-control beaconing.",
            group, dst_ip=dst_ip))
    return alerts


def detect_known_bad_hash(events):
    alerts = []
    by_key = defaultdict(list)
    for ev in events:
        if ev.event_type == "file" and ev.file_hash in KNOWN_BAD_HASHES:
            by_key[(ev.host, ev.file_hash)].append(ev)
    for (host, file_hash), group in sorted(by_key.items()):
        alerts.append(_alert(
            "known_bad_hash", "Critical", host, group[0].user,
            f"Known-bad file hash on {host}",
            f"File {group[0].file_path or 'unknown path'} on {host} has "
            f"SHA-256 {file_hash[:16]}... which is on the synthetic "
            f"known-bad hash list ({len(group)} matching event(s)).",
            group))
    return alerts


def detect_privilege_escalation(events):
    alerts = []
    by_host = defaultdict(list)
    for ev in events:
        if (ev.event_type == "process" and ev.integrity == "SYSTEM"
                and ev.parent_process.lower() in USER_PARENTS):
            by_host[(ev.host, ev.user)].append(ev)
    for (host, user), group in sorted(by_host.items()):
        procs = sorted({e.process_name for e in group})
        alerts.append(_alert(
            "privilege_escalation", "High", host, user,
            f"Privilege escalation pattern on {host}",
            f"{len(group)} process(es) on {host} run at SYSTEM integrity "
            f"from a normal user parent ({', '.join(procs)}); "
            f"parent process(es): {', '.join(sorted({e.parent_process for e in group}))}.",
            group))
    return alerts


RULE_FUNCTIONS = {
    "suspicious_process": detect_suspicious_process,
    "credential_dumping": detect_credential_dumping,
    "lateral_movement": detect_lateral_movement,
    "beaconing": detect_beaconing,
    "known_bad_hash": detect_known_bad_hash,
    "privilege_escalation": detect_privilege_escalation,
}


def detect_all(events, rules=None):
    """Run the selected rules (default: all) and number alerts ALT-001..."""
    alerts = []
    for rule, fn in RULE_FUNCTIONS.items():
        if rules is not None and rule not in rules:
            continue
        alerts.extend(fn(events))
    alerts = sort_alerts(alerts)
    for i, alert in enumerate(alerts, start=1):
        alert.alert_id = f"ALT-{i:03d}"
    return alerts
