from app import create_app
from alerts.alert_manager import save_alert


def test_alert_and_event_api():
    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()

    saved = save_alert({
        "rule_id": "API-TEST-001",
        "category": "API",
        "severity": "Medium",
        "title": "Batch 5 API alert",
        "description": "API integration test",
        "source": "API Test",
        "evidence": {"test": True},
    })
    alert_id = saved["alert_id"]

    response = client.get("/alerts?severity=Medium&category=API&search=Batch%205%20API")
    assert response.status_code == 200
    assert any(item["id"] == alert_id for item in response.get_json()["alerts"])

    response = client.post(f"/alerts/{alert_id}/acknowledge")
    assert response.status_code == 200
    assert response.get_json()["status"] == "Investigating"

    response = client.get(f"/alerts/{alert_id}")
    assert response.status_code == 200
    assert response.get_json()["alert"]["acknowledged_at"]

    response = client.get(f"/events?alert_id={alert_id}")
    assert response.status_code == 200
    assert response.get_json()["total_events"] >= 2


def test_alert_api_validation():
    app = create_app()
    client = app.test_client()
    assert client.get("/alerts?limit=0").status_code == 400
    assert client.get("/events?limit=1001").status_code == 400
    assert client.post("/alerts/999999/acknowledge").status_code == 404
