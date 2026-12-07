"""Tests for synthetic telemetry generation."""

from src.telemetry import generate


def test_normal_dataset_event_count():
    events = generate("normal")
    assert len(events) == 50  # 5 hosts x 10 events


def test_normal_dataset_hosts():
    events = generate("normal")
    assert sorted({e.host for e in events}) == ["WS-001", "WS-002", "WS-003", "WS-004", "WS-005"]


def test_normal_dataset_has_four_sources():
    events = generate("normal")
    assert {e.source for e in events} == {"endpoint", "identity", "network", "cloud"}


def test_attack_dataset_event_count():
    assert len(generate("attack")) == 23


def test_attack_dataset_has_all_event_types():
    events = generate("attack")
    assert {"process", "file", "network", "registry", "logon", "cloud_logon"} <= {e.event_type for e in events}


def test_mixed_dataset_is_normal_plus_reduced_attack():
    normal = generate("normal")
    mixed = generate("mixed")
    assert len(mixed) == len(normal) + 15
    assert "WS-014" in {e.host for e in mixed}


def test_generation_is_deterministic():
    a = generate("attack", seed=42)
    b = generate("attack", seed=42)
    assert [e.as_dict() for e in a] == [e.as_dict() for e in b]


def test_unknown_scenario_raises():
    import pytest
    with pytest.raises(ValueError):
        generate("nope")


def test_event_round_trip_json():
    from src.telemetry import events_from_json, events_to_json
    events = generate("normal")
    back = events_from_json(events_to_json(events))
    assert len(back) == len(events)
    assert back[0].event_id == events[0].event_id
    assert back[0].command_line == events[0].command_line
