import json
import pytest

from detection import custom_rule_manager as manager
from detection.custom_rule_engine import evaluate_custom_rules, evaluate_custom_rule_sample
from detection.engine import run_detection, process_findings

@pytest.fixture(autouse=True)
def isolated_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(manager, "CUSTOM_RULES_PATH", tmp_path / "custom_rules.json")
    monkeypatch.setattr(manager, "_RULES", [])
    yield

def sample_rule(**overrides):
    data = {
        "name": "High CPU process",
        "category": "Process",
        "field": "cpu_percent",
        "operator": "greater_than",
        "value": 75,
        "severity": "High",
        "enabled": True,
        "description": "Detect sustained high CPU sample values."
    }
    data.update(overrides)
    return data

def test_create_custom_rule_generates_unique_id_and_persists():
    rule = manager.create_custom_rule(sample_rule())
    assert rule["rule_id"].startswith("CUSTOM-")
    assert json.loads(manager.CUSTOM_RULES_PATH.read_text())[0]["name"] == "High CPU process"

def test_duplicate_names_are_allowed_but_ids_are_unique():
    first = manager.create_custom_rule(sample_rule())
    second = manager.create_custom_rule(sample_rule())
    assert first["rule_id"] != second["rule_id"]

@pytest.mark.parametrize("data", [
    {"name": "", "category": "Process", "field": "cpu_percent", "operator": "greater_than", "value": 5, "severity": "High"},
    {"name": "Bad field", "category": "Process", "field": "arbitrary_code", "operator": "equals", "value": "x", "severity": "High"},
    {"name": "Bad operator", "category": "Process", "field": "name", "operator": "exec", "value": "x", "severity": "High"},
    {"name": "Bad severity", "category": "Process", "field": "name", "operator": "equals", "value": "x", "severity": "Severe"},
])
def test_invalid_rules_rejected(data):
    with pytest.raises(ValueError):
        manager.create_custom_rule(data)

def test_invalid_regex_rejected():
    with pytest.raises(ValueError):
        manager.create_custom_rule(sample_rule(field="name", operator="regex", value="["))

def test_in_operator_requires_list():
    with pytest.raises(ValueError):
        manager.create_custom_rule(sample_rule(operator="in", value="python"))

def test_rule_update_and_delete():
    rule = manager.create_custom_rule(sample_rule())
    updated = manager.update_custom_rule(rule["rule_id"], {"enabled": False, "severity": "Critical"})
    assert updated["enabled"] is False
    assert updated["severity"] == "Critical"
    assert manager.delete_custom_rule(rule["rule_id"]) is True
    assert manager.get_custom_rule(rule["rule_id"]) is None

def test_custom_rule_matches_process_telemetry_and_creates_finding():
    rule = manager.create_custom_rule(sample_rule())
    findings = evaluate_custom_rules("Process", [{"pid": 123, "name": "python", "cpu_percent": 91}])
    assert len(findings) == 1
    assert findings[0]["rule_id"] == rule["rule_id"]
    assert findings[0]["severity"] == "High"

def test_disabled_custom_rule_does_not_match():
    manager.create_custom_rule(sample_rule(enabled=False))
    assert evaluate_custom_rules("Process", [{"cpu_percent": 99}]) == []

def test_custom_rule_not_matched_in_wrong_category():
    manager.create_custom_rule(sample_rule())
    assert evaluate_custom_rules("Network", [{"cpu_percent": 99}]) == []

def test_numeric_and_string_operators():
    assert evaluate_custom_rule_sample(sample_rule(), {"cpu_percent": 90})["matched"] is True
    assert evaluate_custom_rule_sample(sample_rule(field="name", operator="contains", value="py"), {"name":"python"})["matched"] is True

def test_file_integrity_custom_rule_runs_through_process_findings():
    rule = manager.create_custom_rule({
        "name":"Protect SSH config", "category":"File Integrity", "field":"filepath",
        "operator":"equals", "value":"/etc/ssh/sshd_config", "severity":"Critical"
    })
    result = process_findings([{
        "title":"File Integrity Change Detected", "severity":"Medium",
        "source":"File Integrity Monitoring", "category":"FIM",
        "evidence":{"filepath":"/etc/ssh/sshd_config"}
    }], persist=False)
    assert rule["rule_id"] in {item["rule_id"] for item in result["findings"]}

def test_process_custom_rule_integrated_into_detection_pipeline():
    rule = manager.create_custom_rule(sample_rule())
    result = run_detection(processes=[{
        "pid": 991, "name":"ordinary-worker", "username":"analyst",
        "executable":"/usr/bin/worker", "command_line":["worker"],
        "status":"running", "cpu_percent":92, "memory_percent":2
    }], persist=False)
    assert rule["rule_id"] in {item["rule_id"] for item in result["findings"]}
