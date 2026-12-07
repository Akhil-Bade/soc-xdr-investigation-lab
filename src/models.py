"""Data models for the SOC Operations & XDR Investigation Lab.

All records are synthetic lab data. No real endpoints, users, or incidents
are represented here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# Small synthetic known-bad hash list (invented values, for the lab only).
KNOWN_BAD_HASHES = {
    "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff00001111",
}

# Detection-rule catalogue: rule id -> (title, MITRE ATT&CK technique, tactic).
RULES = {
    "suspicious_process": (
        "Suspicious process execution",
        "T1059.001",
        "Execution (PowerShell)",
    ),
    "credential_dumping": (
        "Credential dumping pattern",
        "T1003.001",
        "Credential Access (LSASS Memory)",
    ),
    "lateral_movement": (
        "Lateral movement",
        "T1021.002",
        "Lateral Movement (SMB/Windows Admin Shares)",
    ),
    "beaconing": (
        "Beaconing / C2-like traffic",
        "T1071.001",
        "Command and Control (Web Protocols)",
    ),
    "known_bad_hash": (
        "Known-bad file hash",
        "T1105",
        "Command and Control (Ingress Tool Transfer)",
    ),
    "privilege_escalation": (
        "Privilege escalation pattern",
        "T1068",
        "Privilege Escalation (Exploitation for Privilege Escalation)",
    ),
}

# Valid triage status transitions. Anything else raises ValueError.
VALID_TRANSITIONS = {
    "New": {"In Progress", "Closed"},
    "In Progress": {"Escalated", "Closed"},
    "Escalated": {"Closed", "In Progress"},
    "Closed": set(),
}

DISPOSITIONS = ("True Positive", "False Positive", "Benign", "Escalate", None)


@dataclass
class EndpointEvent:
    """One synthetic telemetry event from endpoint / identity / network / cloud."""

    event_id: str
    timestamp: str  # ISO 8601
    host: str
    user: str
    source: str  # endpoint | identity | network | cloud
    event_type: str  # process | file | network | registry | logon | cloud_logon
    process_name: str = ""
    command_line: str = ""
    parent_process: str = ""
    file_hash: str = ""
    file_path: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    registry_key: str = ""
    logon_type: str = ""
    integrity: str = ""  # e.g. Medium / High / SYSTEM
    details: str = ""

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}

    @classmethod
    def from_dict(cls, data: dict) -> "EndpointEvent":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Alert:
    """One detection-rule hit, with triage state."""

    alert_id: str
    rule: str
    severity: str
    host: str
    user: str
    title: str
    evidence: str
    technique: str = ""
    mitre_id: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    event_count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    status: str = "New"
    disposition: str | None = None
    analyst: str = ""
    notes: list = field(default_factory=list)

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unknown severity: {self.severity!r}")
        if self.rule in RULES and not self.mitre_id:
            self.mitre_id = RULES[self.rule][1]
            self.technique = RULES[self.rule][0]

    def as_dict(self) -> dict:
        return {**self.__dict__, "notes": list(self.notes)}


def sort_alerts(alerts):
    """Most severe first, then earliest first_seen."""
    return sorted(
        alerts,
        key=lambda a: (SEVERITY_RANK.get(a.severity, 99), a.first_seen or ""),
    )


@dataclass
class Case:
    """A SOC case record grouping alerts, evidence and actions."""

    case_id: str
    title: str
    host: str
    user: str
    severity: str
    status: str = "Open"  # Open | Escalated | Closed
    alert_ids: list = field(default_factory=list)
    analyst: str = ""
    created: str = ""
    summary: str = ""
    evidence: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    escalation: str = ""
    follow_up: str = ""

    def add_evidence(self, note: str):
        self.evidence.append(note)

    def add_action(self, action: str):
        self.actions.append(action)


@dataclass
class Playbook:
    """An EXAMPLE lab playbook for one detection rule."""

    rule: str
    title: str
    trigger: str
    investigation_steps: list
    evidence_to_collect: list
    escalation_criteria: list
    containment_actions: list
    closure_criteria: list
    mitre_id: str = ""
