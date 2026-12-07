"""Alert triage: severity assessment, disposition, status transitions.

Triage statuses: New -> In Progress -> Escalated -> Closed (Closed is
terminal). A disposition is recorded when an analyst closes or escalates
an alert: True Positive, False Positive, Benign, or Escalate.

Escalation is bounded by analyst authority (see docs/playbooks/): an
analyst may escalate to the SOC lead / incident response, but may NOT
authorise containment on their own — that needs the documented approval
in the playbook.
"""

from __future__ import annotations

from .models import VALID_TRANSITIONS


class TriageError(ValueError):
    """Raised for an invalid triage transition or disposition."""


class TriageQueue:
    """In-memory triage queue over a list of alerts."""

    def __init__(self, alerts):
        self.alerts = {a.alert_id: a for a in alerts}

    def get(self, alert_id):
        return self.alerts.get(alert_id)

    def queue(self, severity=None, status=None, analyst=None):
        out = list(self.alerts.values())
        if severity:
            out = [a for a in out if a.severity == severity]
        if status:
            out = [a for a in out if a.status == status]
        if analyst:
            out = [a for a in out if a.analyst == analyst]
        from .models import sort_alerts
        return sort_alerts(out)

    def assign(self, alert_id, analyst):
        alert = self._require(alert_id)
        alert.analyst = analyst
        return alert

    def transition(self, alert_id, new_status, analyst="", note=""):
        """Move an alert to a new status, enforcing VALID_TRANSITIONS."""
        alert = self._require(alert_id)
        allowed = VALID_TRANSITIONS.get(alert.status, set())
        if new_status not in allowed:
            raise TriageError(
                f"Cannot move alert {alert_id} from {alert.status} to "
                f"{new_status}; allowed: {sorted(allowed) or 'none (terminal)'}")
        alert.status = new_status
        if analyst:
            alert.analyst = analyst
        if note:
            alert.notes.append(note)
        return alert

    def dispose(self, alert_id, disposition, analyst="", note=""):
        """Record a disposition and move the alert to its end state.

        True Positive  -> Escalated (needs IR / lead review)
        False Positive -> Closed
        Benign          -> Closed
        Escalate        -> Escalated
        """
        if disposition not in ("True Positive", "False Positive", "Benign", "Escalate"):
            raise TriageError(f"Unknown disposition: {disposition!r}")
        alert = self._require(alert_id)
        target = "Escalated" if disposition in ("True Positive", "Escalate") else "Closed"
        if alert.status == "New" and target == "Escalated":
            # Escalation must go through In Progress first: an analyst has
            # to look at the alert before escalating it.
            raise TriageError(
                f"Cannot escalate alert {alert_id} from New; move it to "
                "In Progress first (an analyst must review before escalating)")
        if target not in VALID_TRANSITIONS.get(alert.status, set()):
            raise TriageError(
                f"Cannot dispose alert {alert_id} as {disposition} from "
                f"status {alert.status}")
        alert.disposition = disposition
        alert.status = target
        if analyst:
            alert.analyst = analyst
        if note:
            alert.notes.append(note)
        return alert

    def add_note(self, alert_id, note, analyst=""):
        alert = self._require(alert_id)
        alert.notes.append(note)
        if analyst:
            alert.analyst = analyst
        return alert

    def _require(self, alert_id):
        alert = self.alerts.get(alert_id)
        if alert is None:
            raise TriageError(f"Unknown alert: {alert_id!r}")
        return alert


def assess_severity(rule, context=None):
    """Severity for a rule, given optional context (e.g. host count).

    Mirrors the severity logic in detection.py so the dashboard and the
    triage view agree on what a rule means.
    """
    context = context or {}
    if rule == "suspicious_process":
        return "Critical" if context.get("encoded") else "High"
    if rule in ("credential_dumping", "known_bad_hash"):
        return "Critical"
    if rule == "lateral_movement":
        return "Critical" if context.get("hosts", 0) >= 6 else "High"
    if rule in ("beaconing", "privilege_escalation"):
        return "High"
    return "Medium"
