import json
import os
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = Path(os.getenv("ZEXXRAVEN_RULE_CONFIG", PROJECT_ROOT / "config" / "detection_rules.json"))

RULE_DEFAULTS = {
    "PROC-001": {"enabled": True, "severity": "High", "threshold": 80},
    "PROC-002": {"enabled": True, "severity": "Medium", "threshold": 20},
    "PROC-003": {"enabled": True, "severity": "Medium"},
    "PROC-004": {"enabled": True, "severity": "High"},
    "PROC-005": {"enabled": True, "severity": "High"},
    "NET-001": {"enabled": True, "severity": "High"},
    "NET-002": {"enabled": True, "severity": "Low"},
    "NET-003": {"enabled": True, "severity": "Low"},
    "NET-004": {"enabled": True, "severity": "Low"},
    "NET-005": {"enabled": True, "severity": "High"},
    "NET-006": {"enabled": True, "severity": "Low"},
    "NET-007": {"enabled": True, "severity": "Low"},
    "NET-008": {"enabled": True, "severity": "Medium"},
    "NET-009": {"enabled": True, "severity": "Medium"},
    "NET-010": {"enabled": True, "severity": "High", "threshold": 8, "window_seconds": 10},
    "FIM-001": {"enabled": True, "severity": "Medium"},
    "FIM-002": {"enabled": True, "severity": "Medium"},
    "FIM-003": {"enabled": True, "severity": "Medium"},
    "FIM-004": {"enabled": True, "severity": "Medium"},
}
VALID_SEVERITIES = {"Informational", "Low", "Medium", "High", "Critical"}


def _load_settings():
    settings = {key: value.copy() for key, value in RULE_DEFAULTS.items()}
    try:
        with CONFIG_PATH.open("r", encoding="utf-8") as config_file:
            stored = json.load(config_file)
        if isinstance(stored, dict):
            for rule_id, values in stored.items():
                if rule_id in settings and isinstance(values, dict):
                    settings[rule_id].update(values)
    except FileNotFoundError:
        pass
    except (OSError, json.JSONDecodeError):
        pass
    return settings


_RULE_SETTINGS = _load_settings()


def get_rule_settings():
    return {rule_id: values.copy() for rule_id, values in _RULE_SETTINGS.items()}


def get_rule_config(rule_id):
    return _RULE_SETTINGS.get(rule_id, {"enabled": True}).copy()


def is_rule_enabled(rule_id):
    return bool(get_rule_config(rule_id).get("enabled", True))


def get_rule_threshold(rule_id, default=None):
    return get_rule_config(rule_id).get("threshold", default)


def configure_rule(rule_id, enabled=None, severity=None, threshold=None, window_seconds=None):
    if rule_id not in RULE_DEFAULTS:
        raise ValueError(f"Unknown rule ID: {rule_id}")
    updated = _RULE_SETTINGS[rule_id].copy()
    if enabled is not None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        updated["enabled"] = enabled
    if severity is not None:
        normalized = "Informational" if severity == "Info" else severity
        if normalized not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {severity}")
        updated["severity"] = normalized
    if threshold is not None:
        if rule_id not in {"PROC-001", "PROC-002", "NET-010"}:
            raise ValueError(f"Rule {rule_id} does not support a threshold")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise ValueError("threshold must be numeric")
        if rule_id in {"PROC-001", "PROC-002"} and not 0 <= threshold <= 100:
            raise ValueError("threshold must be between 0 and 100")
        if rule_id == "NET-010" and not 3 <= threshold <= 100:
            raise ValueError("NET-010 threshold must be between 3 and 100")
        updated["threshold"] = int(threshold) if rule_id == "NET-010" else threshold
    if window_seconds is not None:
        if rule_id != "NET-010":
            raise ValueError(f"Rule {rule_id} does not support a time window")
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
            raise ValueError("window_seconds must be an integer")
        if not 1 <= window_seconds <= 120:
            raise ValueError("window_seconds must be between 1 and 120")
        updated["window_seconds"] = int(window_seconds)
    _RULE_SETTINGS[rule_id] = updated
    _save_settings()
    return updated.copy()


def reset_rule_settings():
    _RULE_SETTINGS.clear()
    _RULE_SETTINGS.update({key: value.copy() for key, value in RULE_DEFAULTS.items()})
    _save_settings()


def _save_settings():
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix="detection_rules_", suffix=".tmp", dir=CONFIG_PATH.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as config_file:
            json.dump(_RULE_SETTINGS, config_file, indent=4)
            config_file.write("\n")
        os.replace(temporary_path, CONFIG_PATH)
    except OSError:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise
