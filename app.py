"""Streamlit dashboard for the SOC Operations & XDR Investigation Lab.

Run:  streamlit run app.py

No login is required in this lab app — authentication lives in the
SecureGRC project. Do not use this dashboard with real data; everything
it shows is synthetic lab telemetry.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pandas as pd
import streamlit as st

from src import database
from src.correlation import correlate_alert
from src.detection import detect_all
from src.reports import case_report, handoff_report
from src.telemetry import events_from_json
from src.triage import TriageQueue

ROOT = Path(__file__).resolve().parent
DATASETS = {"attack": "Attack day", "mixed": "Mixed day", "normal": "Normal day"}

st.set_page_config(page_title="SOC XDR Investigation Lab", layout="wide")
st.title("SOC Operations & XDR Investigation Lab")
st.caption(
    "Simulated XDR-style investigation on **synthetic data only**. "
    "This is NOT Cortex XDR, CrowdStrike, or SentinelOne, and no real "
    "EDR agent or live data is involved. No login in this lab app — "
    "authentication lives in SecureGRC."
)

dataset = st.sidebar.selectbox("Dataset", list(DATASETS), format_func=lambda k: DATASETS[k])
events = events_from_json((ROOT / "data" / f"{dataset}.json").read_text())
alerts = detect_all(events)
queue = TriageQueue(alerts)

# --- KPIs -----------------------------------------------------------------
col1, col2, col3, col4 = st.columns(4)
col1.metric("Events", len(events))
col2.metric("Alerts", len(alerts))
col3.metric("Critical", sum(1 for a in alerts if a.severity == "Critical"))
col4.metric("High", sum(1 for a in alerts if a.severity == "High"))
st.divider()

tab_queue, tab_detail, tab_cases, tab_playbooks, tab_handoff = st.tabs(
    ["Alert queue", "Alert detail", "Cases", "Playbooks", "Shift handoff"])

with tab_queue:
    st.subheader("Alert queue")
    sev = st.multiselect("Severity", ["Critical", "High", "Medium", "Low"],
                         default=["Critical", "High", "Medium", "Low"])
    status = st.multiselect("Status", ["New", "In Progress", "Escalated", "Closed"],
                            default=["New", "In Progress", "Escalated", "Closed"])
    shown = [a for a in alerts if a.severity in sev and a.status in status]
    if not shown:
        st.info("No alerts match these filters.")
    else:
        df = pd.DataFrame([{
            "Alert": a.alert_id, "Severity": a.severity, "Rule": a.rule,
            "MITRE": a.mitre_id, "Host": a.host, "User": a.user,
            "Title": a.title, "Status": a.status,
        } for a in shown])
        st.dataframe(df, use_container_width=True)
        st.bar_chart(df["Severity"].value_counts())

with tab_detail:
    st.subheader("Alert detail — correlated timeline")
    if not alerts:
        st.info("No alerts in this dataset.")
    else:
        choice = st.selectbox("Alert", [a.alert_id for a in alerts],
                              format_func=lambda i: f"{i} — "
                              f"{next(a for a in alerts if a.alert_id == i).title}")
        alert = next(a for a in alerts if a.alert_id == choice)
        st.markdown(f"### {alert.alert_id} [{alert.severity}] {alert.title}")
        st.write(f"**Rule:** {alert.rule} ({alert.mitre_id} — {alert.technique})")
        st.write(f"**Host / user:** {alert.host} / {alert.user}")
        st.write(f"**Window:** {alert.first_seen} to {alert.last_seen} "
                 f"({alert.event_count} event(s))")
        st.write(f"**Evidence:** {alert.evidence}")
        st.write(f"**Status:** {alert.status} | **Disposition:** "
                 f"{alert.disposition or 'not set'} | **Analyst:** {alert.analyst or 'unassigned'}")
        view = correlate_alert(alert, events)
        st.write("**Scope:** "
                 f"{view['summary']['events']} events, hosts "
                 f"{', '.join(view['summary']['hosts'])}, sources "
                 f"{view['summary']['sources']}")
        st.write("**Indicators to pivot on:** IPs "
                 f"{', '.join(view['indicators']['ips']) or 'none'}; processes "
                 f"{', '.join(view['indicators']['processes'])}")
        timeline = pd.DataFrame([{
            "Time": e.timestamp, "Source": e.source, "Type": e.event_type,
            "Host": e.host, "User": e.user, "Process": e.process_name,
            "Command / detail": e.command_line or e.details,
            "Dst IP": e.dst_ip,
        } for e in view["timeline"]])
        st.dataframe(timeline, use_container_width=True)

with tab_cases:
    st.subheader("Case management")
    st.write("Create a case from the alerts on one host. Cases are kept in "
             "the session for this demo; the CLI / database stores them durably.")
    hosts = sorted({a.host for a in alerts})
    if not hosts:
        st.info("No alerts, so no cases to open.")
    else:
        host = st.selectbox("Host", hosts)
        host_alerts = [a for a in alerts if a.host == host]
        case_id = f"CASE-{host}"
        if st.button("Open case for this host"):
            st.session_state[case_id] = {
                "title": f"Investigation: {host}",
                "alerts": [a.alert_id for a in host_alerts],
                "severity": host_alerts[0].severity,
            }
            st.success(f"Opened {case_id} with {len(host_alerts)} alert(s).")
        if case_id in st.session_state:
            info = st.session_state[case_id]
            st.write(f"**{case_id}** — {info['title']} — alerts: "
                     f"{', '.join(info['alerts'])}")
            from src.models import Case
            case = Case(case_id=case_id, title=info["title"], host=host,
                        user=host_alerts[0].user, severity=info["severity"],
                        alert_ids=info["alerts"],
                        summary="Case opened from the dashboard triage view.",
                        evidence=[a.evidence for a in host_alerts])
            st.code(case_report(case, host_alerts), language="markdown")

with tab_playbooks:
    st.subheader("Playbooks (EXAMPLE — lab only)")
    playbook_dir = ROOT / "docs" / "playbooks"
    files = sorted(playbook_dir.glob("*.md"))
    choice = st.selectbox("Playbook", [f.name for f in files])
    st.markdown((playbook_dir / choice).read_text())

with tab_handoff:
    st.subheader("Shift handoff generator")
    outgoing = st.text_input("Outgoing analyst", "analyst-day")
    incoming = st.text_input("Incoming analyst", "analyst-night")
    if st.button("Generate handoff"):
        st.code(handoff_report(alerts, [], outgoing, incoming),
                language="markdown")
