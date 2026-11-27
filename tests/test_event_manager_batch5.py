import pytest

from alerts.event_manager import get_event_count, get_events, log_event


def test_log_event_returns_id_and_persists_details():
    event_id = log_event(
        "test_event",
        "Batch 5 event persistence test",
        severity="Medium",
        source="Unit Test",
        details={"key": "value"},
        rule_id="TEST-001",
        category="TEST",
    )
    event = next(item for item in get_events(search="Batch 5 event persistence") if item["id"] == event_id)
    assert event["event_type"] == "test_event"
    assert event["details"] == {"key": "value"}
    assert event["rule_id"] == "TEST-001"
    assert event["category"] == "TEST"


def test_event_filters():
    log_event(
        "filter_event",
        "Unique event filter target",
        severity="High",
        source="Event Filter Source",
        details={"marker": "batch5"},
        rule_id="EVT-001",
    )
    results = get_events(
        event_type="filter_event",
        severity="High",
        source="Event Filter Source",
        rule_id="EVT-001",
        search="Unique event filter target",
    )
    assert len(results) == 1


def test_event_alert_filter():
    event_id = log_event(
        "alert_linked_event",
        "Event linked to alert",
        alert_id=98765,
    )
    results = get_events(alert_id=98765)
    assert any(item["id"] == event_id for item in results)


def test_event_limit_validation():
    with pytest.raises(ValueError):
        get_events(limit=1001)


def test_event_count_increases():
    before = get_event_count()
    log_event("count_test", "Event count test")
    assert get_event_count() == before + 1


@pytest.mark.parametrize("event_type,description", [("", "valid"), ("valid", "")])
def test_invalid_event_rejected(event_type, description):
    with pytest.raises(ValueError):
        log_event(event_type, description)
