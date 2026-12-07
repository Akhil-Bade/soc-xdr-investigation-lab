"""Reports: case reports, shift handoff reports, console/JSON/Markdown.

Exit codes (used by the CLI): 0 = no alerts, 1 = alerts found,
2 = error (missing file, bad input, ...).
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime

from .models import Case, sort_alerts


def alert_counts(alerts):
    return {
        "total": len(alerts),
        "by_severity": dict(Counter(a.severity for a in alerts)),
        "by_rule": dict(Counter(a.rule for a in alerts)),
        "by_status": dict(Counter(a.status for a in alerts)),
        "by_technique": dict(Counter(a.mitre_id for a in alerts)),
    }


def case_report(case: Case, alerts) -> str:
    """Markdown case report for one investigation."""
    lines = [
        f"# Case {case.case_id}: {case.title}",
        "",
        f"- **Host:** {case.host}",
        f"- **User:** {case.user}",
        f"- **Severity:** {case.severity}",
        f"- **Status:** {case.status}",
        f"- **Analyst:** {case.analyst or 'unassigned'}",
        f"- **Created:** {case.created or 'n/a'}",
        "",
        "## Summary",
        "",
        case.summary or "_No summary recorded yet._",
        "",
        "## Linked alerts",
        "",
    ]
    for a in sort_alerts(alerts):
        lines.append(
            f"- **{a.alert_id}** [{a.severity}] {a.title} "
            f"({a.rule}, {a.mitre_id}) — {a.status}"
            + (f", disposition: {a.disposition}" if a.disposition else ""))
    lines += ["", "## Evidence", ""]
    lines += [f"- {e}" for e in case.evidence] or ["_No evidence recorded yet._"]
    lines += ["", "## Actions taken", ""]
    lines += [f"- {a}" for a in case.actions] or ["_No actions recorded yet._"]
    lines += ["", "## Escalation", "",
              case.escalation or "_Not escalated._",
              "", "## Follow-up", "",
              case.follow_up or "_No follow-up recorded._", ""]
    return "\n".join(lines)


def handoff_report(open_alerts, cases, outgoing_analyst, incoming_analyst,
                   shift_date=None) -> str:
    """Markdown shift handoff: what the incoming analyst must know."""
    date = shift_date or datetime.now().date().isoformat()
    lines = [
        "# SOC Shift Handoff",
        "",
        f"- **Date:** {date}",
        f"- **Outgoing analyst:** {outgoing_analyst}",
        f"- **Incoming analyst:** {incoming_analyst}",
        "",
        "## Open alerts (need attention)",
        "",
    ]
    if not open_alerts:
        lines.append("_No open alerts. Queue is clear._")
    for a in sort_alerts(open_alerts):
        lines.append(
            f"- **{a.alert_id}** [{a.severity}] {a.title} — {a.host} / {a.user} "
            f"({a.rule}, {a.mitre_id}), status {a.status}, "
            f"analyst {a.analyst or 'unassigned'}")
        if a.notes:
            lines.append(f"  - Notes: {'; '.join(a.notes)}")
    lines += ["", "## Open cases", ""]
    open_cases = [c for c in cases if c.status != "Closed"]
    if not open_cases:
        lines.append("_No open cases._")
    for c in open_cases:
        lines.append(
            f"- **{c.case_id}** [{c.severity}] {c.title} — {c.host}, "
            f"status {c.status}, analyst {c.analyst or 'unassigned'}; "
            f"follow-up: {c.follow_up or 'none recorded'}")
    lines += ["",
              "## Watch items",
              "",
              "- Re-check any Escalated case for a response from the SOC lead / IR.",
              "- Any alert still in New at the next handoff is overdue for triage.",
              ""]
    return "\n".join(lines)


def alerts_to_json(alerts) -> str:
    return json.dumps([a.as_dict() for a in sort_alerts(alerts)], indent=2)


def alerts_to_markdown(alerts, dataset_name="") -> str:
    counts = alert_counts(alerts)
    lines = [f"# SOC Alert Report{f' — {dataset_name}' if dataset_name else ''}",
             "",
             f"Total alerts: **{counts['total']}**",
             "",
             "## By severity",
             ""]
    for sev in ("Critical", "High", "Medium", "Low"):
        if counts["by_severity"].get(sev):
            lines.append(f"- {sev}: {counts['by_severity'][sev]}")
    lines += ["", "## By detection rule", ""]
    for rule, n in sorted(counts["by_rule"].items()):
        lines.append(f"- {rule}: {n}")
    lines += ["", "## Alerts", ""]
    for a in sort_alerts(alerts):
        lines.append(f"### {a.alert_id} [{a.severity}] {a.title}")
        lines.append("")
        lines.append(f"- Rule: {a.rule} ({a.mitre_id} — {a.technique})")
        lines.append(f"- Host / user: {a.host} / {a.user}")
        lines.append(f"- Window: {a.first_seen} to {a.last_seen} "
                     f"({a.event_count} event(s))")
        lines.append(f"- Status: {a.status}")
        lines.append(f"- Evidence: {a.evidence}")
        lines.append("")
    return "\n".join(lines)


def console_summary(alerts) -> str:
    counts = alert_counts(alerts)
    lines = [f"Alerts: {counts['total']}"]
    for sev in ("Critical", "High", "Medium", "Low"):
        if counts["by_severity"].get(sev):
            lines.append(f"  {sev}: {counts['by_severity'][sev]}")
    for a in sort_alerts(alerts):
        lines.append(f"  {a.alert_id} [{a.severity}] {a.rule} "
                     f"({a.mitre_id}) {a.title}")
    return "\n".join(lines)
