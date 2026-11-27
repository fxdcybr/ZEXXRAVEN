from app import create_app


def test_rule_catalog_api_returns_all_builtin_rule_metadata():
    app = create_app()
    app.config.update(TESTING=True)
    response = app.test_client().get("/detection/rules/catalog")
    assert response.status_code == 200
    rules = response.get_json()["rules"]
    assert len(rules) == 18
    assert "investigation" in rules["PROC-004"]
    assert "response" in rules["PROC-004"]


def test_rule_detail_api_includes_current_configuration():
    app = create_app()
    client = app.test_client()
    response = client.get("/detection/rules/PROC-001")
    assert response.status_code == 200
    rule = response.get_json()["rule"]
    assert rule["rule_id"] == "PROC-001"
    assert rule["configuration"]["enabled"] is True


def test_unknown_rule_detail_returns_404():
    app = create_app()
    response = app.test_client().get("/detection/rules/UNKNOWN-999")
    assert response.status_code == 404
