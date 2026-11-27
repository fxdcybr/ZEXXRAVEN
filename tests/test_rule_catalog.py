from detection.rule_catalog import get_rule_catalog, get_rule_details


def test_catalog_documents_all_builtin_rules():
    catalog = get_rule_catalog()
    assert len(catalog) == 18
    assert set(catalog) == {
        "PROC-001", "PROC-002", "PROC-003", "PROC-004", "PROC-005",
        "NET-001", "NET-002", "NET-003", "NET-004", "NET-005",
        "NET-006", "NET-007", "NET-008", "NET-009",
        "FIM-001", "FIM-002", "FIM-003", "FIM-004",
    }
    for rule in catalog.values():
        assert rule["name"] and rule["description"] and rule["purpose"]
        assert rule["logic"] and rule["example"]
        assert rule["investigation"] and rule["response"]


def test_catalog_returns_defensive_copies():
    catalog = get_rule_catalog()
    catalog["PROC-001"]["investigation"].append("tamper")
    assert "tamper" not in get_rule_catalog()["PROC-001"]["investigation"]


def test_get_rule_details_includes_id_and_returns_none_for_unknown():
    details = get_rule_details("NET-009")
    assert details["rule_id"] == "NET-009"
    assert details["category"] == "Network"
    assert get_rule_details("NO-SUCH-RULE") is None
