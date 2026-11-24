import pytest

from detection.rule_config import (
    configure_rule,
    get_rule_config,
    get_rule_settings,
    is_rule_enabled,
)


def test_default_rules_are_enabled():
    assert is_rule_enabled("PROC-001") is True
    assert is_rule_enabled("NET-009") is True


def test_configure_rule_persists_settings(monkeypatch, tmp_path):
    import detection.rule_config as rule_config

    monkeypatch.setattr(rule_config, "CONFIG_PATH", tmp_path / "rules.json")
    updated = configure_rule("NET-001", enabled=False, severity="Critical")
    assert updated["enabled"] is False
    assert get_rule_config("NET-001")["severity"] == "Critical"
    assert (tmp_path / "rules.json").exists()


def test_invalid_enabled_type_is_rejected():
    with pytest.raises(ValueError):
        configure_rule("NET-001", enabled="false")


def test_non_threshold_rule_rejects_threshold():
    with pytest.raises(ValueError):
        configure_rule("NET-001", threshold=50)


def test_rule_settings_are_returned_as_copies():
    settings = get_rule_settings()
    settings["PROC-001"]["enabled"] = False
    assert is_rule_enabled("PROC-001") is True
