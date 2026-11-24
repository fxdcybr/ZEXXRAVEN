import pytest

from detection.engine import (
    correlate_findings,
    normalize_finding,
    process_findings,
    run_detection,
)
from detection.rule_config import configure_rule


@pytest.fixture(autouse=True)
def restore_rule_settings(monkeypatch, tmp_path):
    import detection.rule_config as rule_config

    monkeypatch.setattr(rule_config, "CONFIG_PATH", tmp_path / "rules.json")
    original = rule_config.get_rule_settings()
    yield
    rule_config._RULE_SETTINGS.clear()
    rule_config._RULE_SETTINGS.update(original)


def make_finding(rule_id="PROC-003", severity="Medium", pid=1234):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": "Test Detection",
        "description": "Test finding description",
        "pid": pid,
        "process_name": "test-process",
        "evidence": {"test": True},
    }


def test_normalize_finding_adds_standard_fields():
    finding = normalize_finding(make_finding(severity="Info"))
    assert finding["severity"] == "Medium"
    assert finding["rule_id"] == "PROC-003"
    assert finding["source"].startswith("Process Monitoring:")
    assert finding["timestamp"]
    assert finding["category"] == "PROC"
    assert finding["evidence"]["rule_id"] == "PROC-003"
    assert finding["evidence"]["detection_timestamp"] == finding["timestamp"]


def test_unknown_severity_falls_back_to_informational():
    finding = make_finding(rule_id="UNKNOWN-001", severity="strange")
    assert normalize_finding(finding)["severity"] == "Informational"


def test_disabled_rule_is_filtered():
    configure_rule("PROC-003", enabled=False)
    result = process_findings([make_finding()], persist=False)
    assert result["findings"] == []
    assert result["rules_disabled"] == 1


def test_severity_can_be_configured():
    configure_rule("PROC-003", severity="Critical")
    finding = normalize_finding(make_finding())
    assert finding["severity"] == "Critical"


def test_process_threshold_can_be_configured():
    configure_rule("PROC-001", threshold=91)
    from detection.rule_config import get_rule_threshold
    assert get_rule_threshold("PROC-001") == 91


def test_unknown_rule_cannot_be_configured():
    with pytest.raises(ValueError):
        configure_rule("NOPE-999", enabled=False)


def test_invalid_threshold_is_rejected():
    with pytest.raises(ValueError):
        configure_rule("PROC-001", threshold=101)


def test_correlates_findings_for_same_process():
    findings = [make_finding("PROC-003"), make_finding("PROC-005")]
    correlated = correlate_findings(findings)
    assert correlated[0]["correlation_id"] == correlated[1]["correlation_id"]
    assert correlated[0]["related_rule_ids"] == ["PROC-003", "PROC-005"]
    assert correlated[0]["evidence"]["correlation_id"]


def test_does_not_correlate_different_processes():
    findings = [make_finding(pid=100), make_finding(pid=200)]
    correlated = correlate_findings(findings)
    assert "correlation_id" not in correlated[0]
    assert "correlation_id" not in correlated[1]


def test_process_findings_without_persistence():
    result = process_findings([make_finding()], persist=False)
    assert result["findings_detected"] == 1
    assert result["alerts"] == []
    assert result["new_alerts_created"] == 0


def test_fim_rule_is_inferred_from_title():
    finding = {
        "title": "Monitored File Deleted",
        "severity": "Medium",
        "source": "File Integrity Monitoring: /tmp/test.txt",
        "description": "File removed",
        "evidence": {"filepath": "/tmp/test.txt"},
    }
    assert normalize_finding(finding)["rule_id"] == "FIM-002"


def test_run_detection_returns_source_counts(monkeypatch):
    import detection.engine as engine

    monkeypatch.setattr(engine, "analyze_processes", lambda processes: [make_finding()])
    monkeypatch.setattr(engine, "analyze_network_connections", lambda connections: [])
    result = run_detection(processes=[{"pid": 1}], persist=False)
    assert result["processes_analyzed"] == 1
    assert result["connections_analyzed"] == 0
    assert result["sources_analyzed"] == ["process"]
    assert result["findings_detected"] == 1


def test_persisted_findings_use_existing_alert_manager():
    finding = make_finding()
    first = process_findings([finding], persist=True)
    second = process_findings([finding], persist=True)
    assert first["new_alerts_created"] == 1
    assert second["duplicates_suppressed"] == 1
    assert first["alerts"][0]["alert_id"] == second["alerts"][0]["alert_id"]


def test_network_findings_get_distinct_sources_by_destination():
    first = {
        "rule_id": "NET-006",
        "title": "Connection to Unusual Remote Port",
        "severity": "Low",
        "source": "Network Monitoring",
        "description": "Remote port indicator",
        "evidence": {"remote_address": {"ip": "198.51.100.10", "port": 4444}},
    }
    second = {
        **first,
        "evidence": {"remote_address": {"ip": "198.51.100.20", "port": 4444}},
    }
    assert normalize_finding(first)["source"] != normalize_finding(second)["source"]
