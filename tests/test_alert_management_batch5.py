import pytest

from alerts.alert_manager import (
    acknowledge_alert,
    get_alert,
    get_alert_count,
    get_alerts,
    save_alert,
    update_alert_status,
)
from alerts.event_manager import get_events


def make_finding(**overrides):
    finding = {
        "rule_id": "TEST-ALERT-001",
        "category": "TEST",
        "severity": "High",
        "title": "Batch 5 alert test",
        "description": "Alert manager test finding",
        "source": "Unit Test",
        "evidence": {"sample": True},
    }
    finding.update(overrides)
    return finding


def test_alert_contains_metadata_and_timestamps():
    result = save_alert(make_finding(title="Metadata alert"))
    alert = get_alert(result["alert_id"])
    assert alert["rule_id"] == "TEST-ALERT-001"
    assert alert["category"] == "TEST"
    assert alert["status"] == "New"
    assert alert["timestamp"]
    assert alert["acknowledged_at"] is None
    assert alert["resolved_at"] is None


def test_alert_duplicate_is_suppressed():
    finding = make_finding(title="Duplicate batch 5 alert")
    first = save_alert(finding)
    second = save_alert(finding)
    assert first["duplicate"] is False
    assert second["duplicate"] is True
    assert first["alert_id"] == second["alert_id"]


def test_resolved_alert_can_be_created_again():
    finding = make_finding(title="Reopenable batch 5 alert")
    first = save_alert(finding)
    assert update_alert_status(first["alert_id"], "Resolved")
    second = save_alert(finding)
    assert second["duplicate"] is False
    assert second["alert_id"] != first["alert_id"]


def test_acknowledge_alert_updates_status_and_timestamp():
    result = save_alert(make_finding(title="Acknowledge test"))
    assert acknowledge_alert(result["alert_id"])
    alert = get_alert(result["alert_id"])
    assert alert["status"] == "Investigating"
    assert alert["acknowledged_at"]


def test_update_status_records_resolution_timestamp():
    result = save_alert(make_finding(title="Resolve test"))
    assert update_alert_status(result["alert_id"], "Resolved")
    alert = get_alert(result["alert_id"])
    assert alert["status"] == "Resolved"
    assert alert["resolved_at"]


def test_invalid_status_is_rejected():
    with pytest.raises(ValueError):
        update_alert_status(1, "Closed")


def test_missing_alert_returns_false():
    assert update_alert_status(999999, "Resolved") is False
    assert acknowledge_alert(999999) is False


def test_alert_filters():
    save_alert(make_finding(
        title="Filter target alert",
        rule_id="TEST-FILTER-001",
        category="FILTER",
        severity="Critical",
        source="Filter Source",
    ))
    results = get_alerts(
        severity="Critical",
        category="FILTER",
        source="Filter Source",
        rule_id="TEST-FILTER-001",
        search="Filter target",
    )
    assert len(results) == 1
    assert results[0]["title"] == "Filter target alert"


def test_alert_limit_validation():
    with pytest.raises(ValueError):
        get_alerts(limit=0)


def test_alert_count():
    before = get_alert_count()
    save_alert(make_finding(title="Count target alert"))
    assert get_alert_count() == before + 1


def test_alert_lifecycle_is_audited():
    result = save_alert(make_finding(title="Audit lifecycle alert"))
    update_alert_status(result["alert_id"], "Investigating")
    update_alert_status(result["alert_id"], "Resolved")
    events = get_events(alert_id=result["alert_id"])
    event_types = {event["event_type"] for event in events}
    assert "alert_created" in event_types
    assert "alert_status_changed" in event_types
