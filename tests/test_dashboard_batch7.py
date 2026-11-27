from app import create_app
from alerts.alert_manager import save_alert
from database.file_db import record_file_event


def test_dashboard_page_and_summary():
    app = create_app()
    app.config.update(TESTING=True)
    client = app.test_client()
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert b"ZEXXRAVEN" in page.data
    summary = client.get("/dashboard/summary")
    assert summary.status_code == 200
    data = summary.get_json()
    assert {"alerts", "processes", "network", "files", "events", "response"} <= set(data)
    assert "recent_alerts" in data and "recent_events" in data


def test_dashboard_summary_reflects_alerts():
    app = create_app()
    client = app.test_client()
    saved = save_alert({
        "title": "Batch 7 dashboard test", "severity": "Critical",
        "source": "Dashboard Test", "rule_id": "DASH-TEST-001",
        "category": "TEST", "description": "Dashboard summary integration test",
    })
    response = client.get("/dashboard/summary")
    assert response.status_code == 200
    data = response.get_json()
    assert data["alerts"]["critical"] >= 1
    assert any(item["id"] == saved["alert_id"] for item in data["recent_alerts"])


def test_dashboard_file_activity_endpoint():
    app = create_app()
    client = app.test_client()
    record_file_event("Modified", "/tmp/zexxraven-batch7-test.txt", severity="Medium", details={"sha256": "test"})
    response = client.get("/dashboard/files")
    assert response.status_code == 200
    assert any("zexxraven-batch7-test.txt" in item["description"] for item in response.get_json()["events"])
    assert client.get("/dashboard/files?limit=0").status_code == 400


def test_dashboard_file_baseline_endpoint():
    from database.file_db import update_monitored_file
    app = create_app()
    client = app.test_client()
    update_monitored_file("/tmp/zexxraven-batch7-baseline.txt", "abc123")
    response = client.get("/dashboard/files/baseline")
    assert response.status_code == 200
    assert any(item["filepath"].endswith("zexxraven-batch7-baseline.txt") for item in response.get_json()["files"])
    assert client.get("/dashboard/files/baseline?limit=0").status_code == 400
