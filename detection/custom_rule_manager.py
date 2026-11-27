import json
import os
import re
import tempfile
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CUSTOM_RULES_PATH = Path(os.getenv("ZEXXRAVEN_CUSTOM_RULES", PROJECT_ROOT / "config" / "custom_detection_rules.json"))
CATEGORIES = {"Process", "Network", "File Integrity"}
SEVERITIES = {"Informational", "Low", "Medium", "High", "Critical"}
OPERATORS = {"equals", "contains", "starts_with", "ends_with", "regex", "greater_than", "less_than", "in"}
FIELDS = {
    "Process": {"name", "pid", "username", "exe", "cmdline", "status", "cpu_percent", "memory_percent"},
    "Network": {"status", "pid", "process_name", "process_exe", "local_ip", "local_port", "remote_ip", "remote_port"},
    "File Integrity": {"title", "source", "description", "filepath", "event"},
}

def _read():
    try:
        data = json.loads(CUSTOM_RULES_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except FileNotFoundError:
        return []
    except (OSError, json.JSONDecodeError):
        return []

_RULES = _read()

def _save():
    CUSTOM_RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix="custom_rules_", suffix=".tmp", dir=CUSTOM_RULES_PATH.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(_RULES, handle, indent=2)
            handle.write("\n")
        os.replace(temp, CUSTOM_RULES_PATH)
    except OSError:
        try: os.unlink(temp)
        except OSError: pass
        raise

def list_custom_rules():
    return [dict(rule) for rule in _RULES]

def get_custom_rule(rule_id):
    rule = next((item for item in _RULES if item["rule_id"] == rule_id), None)
    return dict(rule) if rule else None

def validate_rule(data, partial=False, existing=None):
    if not isinstance(data, dict):
        raise ValueError("Rule must be a JSON object")
    current = dict(existing or {})
    merged = {**current, **data}
    required = {"name", "category", "field", "operator", "value", "severity"}
    if not partial and required - set(merged):
        raise ValueError("Missing required fields: " + ", ".join(sorted(required - set(merged))))
    if "name" in merged and (not isinstance(merged["name"], str) or not merged["name"].strip() or len(merged["name"]) > 100):
        raise ValueError("name must be a non-empty string up to 100 characters")
    if "category" in merged and merged["category"] not in CATEGORIES:
        raise ValueError("Unsupported rule category")
    category = merged.get("category")
    if "field" in merged and (not category or merged["field"] not in FIELDS[category]):
        raise ValueError("Field is not supported for this category")
    if "operator" in merged and merged["operator"] not in OPERATORS:
        raise ValueError("Unsupported operator")
    if "severity" in merged and merged["severity"] not in SEVERITIES:
        raise ValueError("Unsupported severity")
    if "enabled" in merged and not isinstance(merged["enabled"], bool):
        raise ValueError("enabled must be a boolean")
    if "value" in merged:
        value = merged["value"]
        if merged.get("operator") == "in":
            if not isinstance(value, list) or not value or len(value) > 50 or any(not isinstance(v, (str, int, float)) for v in value):
                raise ValueError("The 'in' operator requires a non-empty list of up to 50 scalar values")
        elif not isinstance(value, (str, int, float)) or isinstance(value, bool):
            raise ValueError("value must be a string or number")
        elif isinstance(value, str) and (not value or len(value) > 500):
            raise ValueError("String values must contain 1 to 500 characters")
        if merged.get("operator") == "regex":
            try: re.compile(str(value))
            except re.error as error: raise ValueError(f"Invalid regular expression: {error}") from error
    return merged

def create_custom_rule(data):
    validated = validate_rule(data)
    validated["rule_id"] = "CUSTOM-" + uuid.uuid4().hex[:8].upper()
    validated["enabled"] = validated.get("enabled", True)
    validated["description"] = str(validated.get("description", "")).strip()[:500]
    _RULES.append(validated)
    _save()
    return dict(validated)

def update_custom_rule(rule_id, data):
    index = next((i for i, item in enumerate(_RULES) if item["rule_id"] == rule_id), None)
    if index is None: return None
    updated = validate_rule(data, partial=True, existing=_RULES[index])
    updated["rule_id"] = rule_id
    _RULES[index] = updated
    _save()
    return dict(updated)

def delete_custom_rule(rule_id):
    index = next((i for i, item in enumerate(_RULES) if item["rule_id"] == rule_id), None)
    if index is None: return False
    _RULES.pop(index)
    _save()
    return True

def reset_custom_rules():
    _RULES.clear()
    _save()
