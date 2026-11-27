import pytest

from app import create_app


@pytest.fixture()
def client():
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


def test_response_process_endpoint_requires_confirmation(client):
    response = client.post("/response/process/terminate", json={"pid": 1234})
    assert response.status_code == 400
    assert "confirmation" in response.get_json()["error"]


def test_response_quarantine_endpoint_requires_confirmation(client, tmp_path):
    target = tmp_path / "sample.txt"
    target.write_text("test", encoding="utf-8")
    response = client.post("/response/files/quarantine", json={"filepath": str(target)})
    assert response.status_code == 400
    assert target.exists()


def test_response_network_endpoint_validates_ip(client):
    response = client.post("/response/network/block", json={"ip": "not-an-ip", "confirm": True})
    assert response.status_code == 400


def test_response_action_history_endpoint(client):
    response = client.get("/response/actions")
    assert response.status_code == 200
    assert "actions" in response.get_json()
