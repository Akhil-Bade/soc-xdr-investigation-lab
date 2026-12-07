"""Correlation: join endpoint, identity, network and cloud telemetry
into one investigation timeline for a host / user / IP.

A SOC investigation is rarely one log line. This module takes the raw
synthetic events and builds, for a given scope (host, user, or IP),
a single time-ordered timeline with the source of each event labelled,
so an analyst can see the attack chain in order.
"""

from __future__ import annotations

from collections import Counter, defaultdict

from .models import EndpointEvent


def build_timeline(events, host=None, user=None, ip=None):
    """All events matching the scope, sorted by timestamp.

    At least one of host / user / ip must be given. An event matches if
    it matches ANY of the supplied scope values (host, user, or dst_ip).
    """
    if not (host or user or ip):
        raise ValueError("build_timeline needs at least one of host, user, ip")
    out = []
    for ev in events:
        if host and ev.host == host:
            out.append(ev)
        elif user and ev.user == user:
            out.append(ev)
        elif ip and ev.dst_ip == ip:
            out.append(ev)
    return sorted(out, key=lambda e: (e.timestamp, e.event_id))


def scope_summary(events):
    """Counts that help scope an investigation: hosts, users, IPs, sources."""
    return {
        "events": len(events),
        "hosts": sorted({e.host for e in events}),
        "users": sorted({e.user for e in events}),
        "dst_ips": sorted({e.dst_ip for e in events if e.dst_ip}),
        "sources": dict(Counter(e.source for e in events)),
        "event_types": dict(Counter(e.event_type for e in events)),
    }


def related_indicators(events, host=None, user=None):
    """Pivot: for a host/user, the IPs, processes and hashes seen.

    Returns the sets an analyst would pivot on next (other hosts that
    talked to the same C2 IP, other users on the same host, ...).
    """
    timeline = build_timeline(events, host=host, user=user)
    ips = sorted({e.dst_ip for e in timeline if e.dst_ip})
    processes = sorted({e.process_name for e in timeline if e.process_name})
    hashes = sorted({e.file_hash for e in timeline if e.file_hash})
    other_hosts = sorted({e.host for e in events
                          if e.dst_ip in ips and e.host != host})
    return {
        "ips": ips,
        "processes": processes,
        "hashes": hashes,
        "other_hosts_seen_with_same_ips": other_hosts,
        "timeline_events": len(timeline),
    }


def correlate_alert(alert, events):
    """Build the investigation view for one alert: timeline + summary."""
    timeline = build_timeline(
        events, host=alert.host, user=alert.user,
        ip=alert.dst_ip or None)
    # Keep the timeline focused: only events on the alert's host, plus
    # events elsewhere that touched the alert's destination IP.
    focused = [e for e in timeline
               if e.host == alert.host or (alert.dst_ip and e.dst_ip == alert.dst_ip)]
    return {
        "alert_id": alert.alert_id,
        "rule": alert.rule,
        "mitre_id": alert.mitre_id,
        "severity": alert.severity,
        "host": alert.host,
        "user": alert.user,
        "summary": scope_summary(focused),
        "indicators": related_indicators(events, host=alert.host, user=alert.user),
        "timeline": focused,
    }
