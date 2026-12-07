"""SQLite storage for events, alerts and cases.

One file per dataset (data/soc.db by default). The schema is small and
deliberate: events as ingested, alerts as detected, cases as the SOC
record of an investigation.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Alert, Case, EndpointEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT, host TEXT, user TEXT, source TEXT, event_type TEXT,
    process_name TEXT, command_line TEXT, parent_process TEXT,
    file_hash TEXT, file_path TEXT, dst_ip TEXT, dst_port INTEGER,
    registry_key TEXT, logon_type TEXT, integrity TEXT, details TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule TEXT, severity TEXT, host TEXT, user TEXT, title TEXT,
    evidence TEXT, technique TEXT, mitre_id TEXT, src_ip TEXT, dst_ip TEXT,
    event_count INTEGER, first_seen TEXT, last_seen TEXT,
    status TEXT, disposition TEXT, analyst TEXT, notes TEXT
);
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT, host TEXT, user TEXT, severity TEXT, status TEXT,
    alert_ids TEXT, analyst TEXT, created TEXT, summary TEXT,
    evidence TEXT, actions TEXT, escalation TEXT, follow_up TEXT
);
"""


def connect(db_path):
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def store_events(conn, events):
    for ev in events:
        conn.execute(
            "INSERT OR REPLACE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ev.event_id, ev.timestamp, ev.host, ev.user, ev.source,
             ev.event_type, ev.process_name, ev.command_line,
             ev.parent_process, ev.file_hash, ev.file_path, ev.dst_ip,
             ev.dst_port, ev.registry_key, ev.logon_type, ev.integrity,
             ev.details))
    conn.commit()


def store_alerts(conn, alerts):
    for a in alerts:
        conn.execute(
            "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a.alert_id, a.rule, a.severity, a.host, a.user, a.title,
             a.evidence, a.technique, a.mitre_id, a.src_ip, a.dst_ip,
             a.event_count, a.first_seen, a.last_seen, a.status,
             a.disposition, a.analyst, json.dumps(a.notes)))
    conn.commit()


def store_case(conn, case):
    conn.execute(
        "INSERT OR REPLACE INTO cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (case.case_id, case.title, case.host, case.user, case.severity,
         case.status, json.dumps(case.alert_ids), case.analyst,
         case.created, case.summary, json.dumps(case.evidence),
         json.dumps(case.actions), case.escalation, case.follow_up))
    conn.commit()


def _alert_from_row(row):
    d = dict(row)
    d["notes"] = json.loads(d["notes"] or "[]")
    return Alert(**d)


def load_alerts(conn):
    return [_alert_from_row(r) for r in conn.execute(
        "SELECT * FROM alerts ORDER BY alert_id")]


def load_events(conn):
    cols = [c[1] for c in conn.execute("PRAGMA table_info(events)")]
    return [EndpointEvent(**{k: r[k] for k in cols})
            for r in conn.execute("SELECT * FROM events ORDER BY timestamp")]


def load_cases(conn):
    cases = []
    for r in conn.execute("SELECT * FROM cases ORDER BY case_id"):
        d = dict(r)
        for k in ("alert_ids", "evidence", "actions"):
            d[k] = json.loads(d[k] or "[]")
        cases.append(Case(**d))
    return cases
