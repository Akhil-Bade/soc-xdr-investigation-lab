"""Tests for correlation, reports, the database, and the CLI."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

from src import database, reports  # noqa: E402
from src.correlation import build_timeline, correlate_alert, related_indicators, scope_summary  # noqa: E402
from src.detection import detect_all  # noqa: E402
from src.models import Case  # noqa: E402
from src.telemetry import generate  # noqa: E402


@pytest.fixture()
def attack_events():
    return generate("attack")


@pytest.fixture()
def attack_alerts(attack_events):
    return detect_all(attack_events)


# --- correlation ------------------------------------------------------------

def test_timeline_is_time_ordered(attack_events):
    timeline = build_timeline(attack_events, host="WS-014")
    stamps = [e.timestamp for e in timeline]
    assert stamps == sorted(stamps)
    assert len(timeline) == 23


def test_timeline_filters_by_host(attack_events):
    timeline = build_timeline(attack_events, host="WS-014")
    assert all(e.host == "WS-014" for e in timeline)


def test_timeline_by_ip_includes_other_hosts(attack_events):
    mixed = generate("mixed")
    timeline = build_timeline(mixed, ip="185.220.101.47")
    assert timeline  # beacons + cloud logon reference the C2 IP
    assert all(e.dst_ip == "185.220.101.47" for e in timeline)


def test_timeline_needs_a_scope(attack_events):
    with pytest.raises(ValueError):
        build_timeline(attack_events)


def test_scope_summary_counts(attack_events):
    summary = scope_summary(attack_events)
    assert summary["events"] == 23
    assert summary["hosts"] == ["WS-014"]
    assert summary["users"] == ["jdoe"]
    assert summary["sources"] == {"endpoint": 8, "identity": 1, "network": 13, "cloud": 1}


def test_related_indicators_pivot(attack_events):
    info = related_indicators(attack_events, host="WS-014")
    assert "185.220.101.47" in info["ips"]
    assert "powershell.exe" in info["processes"]
    assert info["hashes"]  # the known-bad hash is listed
    assert info["timeline_events"] == 23


def test_correlate_alert_returns_timeline(attack_events, attack_alerts):
    view = correlate_alert(attack_alerts[0], attack_events)
    assert view["alert_id"] == attack_alerts[0].alert_id
    assert view["timeline"]
    stamps = [e.timestamp for e in view["timeline"]]
    assert stamps == sorted(stamps)


# --- reports ----------------------------------------------------------------

def test_alert_counts(attack_alerts):
    counts = reports.alert_counts(attack_alerts)
    assert counts["total"] == 8
    assert counts["by_severity"] == {"Critical": 3, "High": 5}
    assert counts["by_rule"]["suspicious_process"] == 3


def test_case_report_contains_key_fields(attack_alerts):
    case = Case(case_id="CASE-WS-014", title="Investigation: WS-014",
                host="WS-014", user="jdoe", severity="Critical",
                alert_ids=[a.alert_id for a in attack_alerts],
                summary="Encoded PowerShell led to credential dumping.",
                evidence=["powershell -enc observed"],
                actions=["Isolated host (approved by SOC lead)"],
                escalation="Escalated to IR at 10:15.",
                follow_up="Re-image host after IR review.")
    text = reports.case_report(case, attack_alerts)
    for fragment in ("CASE-WS-014", "WS-014", "jdoe", "Critical",
                     "Encoded PowerShell", "Isolated host",
                     "Escalated to IR", "Re-image host"):
        assert fragment in text


def test_handoff_report_lists_open_alerts(attack_alerts):
    text = reports.handoff_report(attack_alerts, [], "analyst-day", "analyst-night")
    assert "analyst-day" in text and "analyst-night" in text
    assert "ALT-001" in text
    assert "Watch items" in text


def test_handoff_report_empty_queue():
    text = reports.handoff_report([], [], "a", "b")
    assert "Queue is clear" in text


def test_alerts_json_round_trip(attack_alerts):
    data = json.loads(reports.alerts_to_json(attack_alerts))
    assert len(data) == 8
    assert data[0]["severity"] == "Critical"


def test_alerts_markdown_has_sections(attack_alerts):
    text = reports.alerts_to_markdown(attack_alerts, dataset_name="attack.json")
    assert "Total alerts: **8**" in text
    assert "By severity" in text and "By detection rule" in text


def test_console_summary(attack_alerts):
    text = reports.console_summary(attack_alerts)
    assert text.startswith("Alerts: 8")
    assert "Critical: 3" in text


# --- database ---------------------------------------------------------------

def test_database_round_trip(tmp_path, attack_events, attack_alerts):
    db = tmp_path / "soc.db"
    conn = database.connect(db)
    database.store_events(conn, attack_events)
    database.store_alerts(conn, attack_alerts)
    case = Case(case_id="CASE-WS-014", title="Investigation: WS-014",
                host="WS-014", user="jdoe", severity="Critical",
                alert_ids=[a.alert_id for a in attack_alerts])
    database.store_case(conn, case)
    assert len(database.load_events(conn)) == 23
    loaded = database.load_alerts(conn)
    assert len(loaded) == 8 and loaded[0].alert_id == "ALT-001"
    assert len(database.load_cases(conn)) == 1
    conn.close()


# --- CLI --------------------------------------------------------------------

def _run_cli(*args):
    return subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), *args],
        capture_output=True, text=True, cwd=ROOT)


def test_cli_attack_exit_code_1(tmp_path):
    result = _run_cli("data/attack.json")
    assert result.returncode == 1
    assert "Alerts: 8" in result.stdout


def test_cli_normal_exit_code_0():
    result = _run_cli("data/normal.json")
    assert result.returncode == 0
    assert "Alerts: 0" in result.stdout


def test_cli_mixed_exit_code_1():
    result = _run_cli("data/mixed.json")
    assert result.returncode == 1
    assert "Alerts: 6" in result.stdout


def test_cli_missing_file_exit_code_2():
    result = _run_cli("data/does-not-exist.json")
    assert result.returncode == 2


def test_cli_unknown_rule_exit_code_2():
    result = _run_cli("data/attack.json", "--rule", "not_a_rule")
    assert result.returncode == 2


def test_cli_severity_filter():
    result = _run_cli("data/attack.json", "--severity", "Critical")
    assert result.returncode == 1
    assert "Critical: 3" in result.stdout
    assert "High:" not in result.stdout


def test_cli_rule_filter():
    result = _run_cli("data/attack.json", "--rule", "beaconing")
    assert result.returncode == 1
    assert "Alerts: 1" in result.stdout


def test_cli_writes_json_and_md(tmp_path):
    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    result = _run_cli("data/attack.json", "--json", str(out_json), "--md", str(out_md))
    assert result.returncode == 1
    data = json.loads(out_json.read_text())
    assert len(data) == 8
    assert "Total alerts: **8**" in out_md.read_text()


def test_cli_writes_db(tmp_path):
    db = tmp_path / "soc.db"
    result = _run_cli("data/attack.json", "--db", str(db))
    assert result.returncode == 1
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 8
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 23
    conn.close()
