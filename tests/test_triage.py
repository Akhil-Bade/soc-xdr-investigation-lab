"""Tests for triage: status transitions, dispositions, severity mapping."""

import pytest

from src.detection import detect_all
from src.telemetry import generate
from src.triage import TriageError, TriageQueue, assess_severity


@pytest.fixture()
def queue():
    alerts = detect_all(generate("attack"))
    return TriageQueue(alerts)


def test_queue_filters_by_severity(queue):
    assert len(queue.queue(severity="Critical")) == 3
    assert len(queue.queue(severity="High")) == 5


def test_queue_filters_by_status(queue):
    assert len(queue.queue(status="New")) == 8
    assert queue.queue(status="Closed") == []


def test_assign_sets_analyst(queue):
    alert = queue.assign("ALT-001", "analyst-day")
    assert alert.analyst == "analyst-day"


def test_valid_transition_new_to_in_progress(queue):
    alert = queue.transition("ALT-001", "In Progress", analyst="analyst-day")
    assert alert.status == "In Progress"


def test_valid_transition_in_progress_to_escalated(queue):
    queue.transition("ALT-001", "In Progress")
    alert = queue.transition("ALT-001", "Escalated")
    assert alert.status == "Escalated"


def test_valid_transition_new_to_closed(queue):
    alert = queue.transition("ALT-001", "Closed")
    assert alert.status == "Closed"


def test_invalid_transition_new_to_escalated(queue):
    with pytest.raises(TriageError):
        queue.transition("ALT-001", "Escalated")


def test_invalid_transition_closed_is_terminal(queue):
    queue.transition("ALT-001", "Closed")
    with pytest.raises(TriageError):
        queue.transition("ALT-001", "In Progress")


def test_transition_unknown_alert_raises(queue):
    with pytest.raises(TriageError):
        queue.transition("ALT-999", "Closed")


def test_transition_records_note(queue):
    queue.transition("ALT-001", "In Progress", note="Started investigation")
    assert "Started investigation" in queue.get("ALT-001").notes


def test_dispose_false_positive_closes(queue):
    alert = queue.dispose("ALT-001", "False Positive", analyst="analyst-day",
                          note="Known admin script")
    assert alert.status == "Closed"
    assert alert.disposition == "False Positive"


def test_dispose_benign_closes(queue):
    alert = queue.dispose("ALT-002", "Benign")
    assert alert.status == "Closed" and alert.disposition == "Benign"


def test_dispose_true_positive_escalates_after_review(queue):
    queue.transition("ALT-001", "In Progress")
    alert = queue.dispose("ALT-001", "True Positive")
    assert alert.status == "Escalated" and alert.disposition == "True Positive"


def test_dispose_escalate_from_new_raises(queue):
    with pytest.raises(TriageError):
        queue.dispose("ALT-001", "Escalate")


def test_dispose_true_positive_from_new_raises(queue):
    with pytest.raises(TriageError):
        queue.dispose("ALT-001", "True Positive")


def test_dispose_unknown_disposition_raises(queue):
    with pytest.raises(TriageError):
        queue.dispose("ALT-001", "Maybe")


def test_dispose_closed_alert_raises(queue):
    queue.transition("ALT-001", "Closed")
    with pytest.raises(TriageError):
        queue.dispose("ALT-001", "Benign")


def test_add_note(queue):
    queue.add_note("ALT-001", "Checked host WS-014", analyst="analyst-day")
    alert = queue.get("ALT-001")
    assert "Checked host WS-014" in alert.notes
    assert alert.analyst == "analyst-day"


def test_assess_severity_encoded_powershell():
    assert assess_severity("suspicious_process", {"encoded": True}) == "Critical"
    assert assess_severity("suspicious_process", {"encoded": False}) == "High"


def test_assess_severity_lateral_movement_boundary():
    assert assess_severity("lateral_movement", {"hosts": 3}) == "High"
    assert assess_severity("lateral_movement", {"hosts": 6}) == "Critical"
    assert assess_severity("lateral_movement", {"hosts": 2}) == "High"


def test_assess_severity_known_rules():
    assert assess_severity("credential_dumping") == "Critical"
    assert assess_severity("known_bad_hash") == "Critical"
    assert assess_severity("beaconing") == "High"
    assert assess_severity("privilege_escalation") == "High"
    assert assess_severity("something_new") == "Medium"
