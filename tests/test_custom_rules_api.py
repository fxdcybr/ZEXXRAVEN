import pytest
from app import create_app
from detection import custom_rule_manager as manager

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(manager, "CUSTOM_RULES_PATH", tmp_path / "custom_rules.json")
    monkeypatch.setattr(manager, "_RULES", [])
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()

def payload():
    return {"name":"SSH config modified","category":"File Integrity","field":"filepath",
            "operator":"equals","value":"/etc/ssh/sshd_config","severity":"High","enabled":True}

def test_custom_rule_crud(client):
    created = client.post("/detection/custom-rules", json=payload())
    assert created.status_code == 201
    rule_id = created.get_json()["rule"]["rule_id"]
    assert rule_id.startswith("CUSTOM-")
    assert len(client.get("/detection/custom-rules").get_json()["rules"]) == 1
    updated = client.put(f"/detection/custom-rules/{rule_id}", json={"enabled":False})
    assert updated.status_code == 200
    assert updated.get_json()["rule"]["enabled"] is False
    deleted = client.delete(f"/detection/custom-rules/{rule_id}")
    assert deleted.status_code == 200
    assert client.get("/detection/custom-rules").get_json()["rules"] == []

def test_custom_rule_validation_api(client):
    response = client.post("/detection/custom-rules", json={**payload(), "field":"not_allowed"})
    assert response.status_code == 400

def test_custom_rule_test_endpoint(client):
    response = client.post("/detection/custom-rules/test", json={
        "rule": payload(), "event":{"filepath":"/etc/ssh/sshd_config"}
    })
    assert response.status_code == 200
    assert response.get_json()["matched"] is True

def test_unknown_custom_rule_update_returns_404(client):
    assert client.put("/detection/custom-rules/CUSTOM-UNKNOWN", json={"enabled":False}).status_code == 404


def test_process_scan_endpoint_evaluates_custom_rules(client, monkeypatch):
    import app as app_module

    manager.create_custom_rule({
        "name": "CPU scan integration",
        "category": "Process",
        "field": "cpu_percent",
        "operator": "greater_than",
        "value": 5,
        "severity": "Critical",
        "enabled": True,
    })
    monkeypatch.setattr(app_module, "get_running_processes", lambda: [
        {"pid": 4242, "ppid": 1, "name": "test-worker", "username": "tester",
         "executable": "/tmp/test-worker", "command_line": ["test-worker"],
         "status": "running", "cpu_percent": 99.0, "memory_percent": 1.0}
    ])

    response = client.post("/scan/processes")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["processes_analyzed"] == 1
    assert payload["findings_detected"] >= 1
    assert payload["new_alerts_created"] >= 1
    custom = [
        item for item in payload["alerts"]
        if item["finding"]["rule_id"].startswith("CUSTOM-")
    ]
    assert len(custom) == 1
    assert custom[0]["finding"]["severity"] == "Critical"
