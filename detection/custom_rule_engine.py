from detection.custom_rule_manager import list_custom_rules

def _value(event, field):
    aliases = {
        "name": ("name", "process.name"),
        "exe": ("exe", "executable", "process.exe"),
        "cmdline": ("cmdline", "command_line"),
        "process_name": ("process_name", "process.name", "name"),
        "process_exe": ("process_exe", "process.exe", "executable"),
        "local_ip": ("local_ip", "local_address.ip"),
        "local_port": ("local_port", "local_address.port"),
        "remote_ip": ("remote_ip", "remote_address.ip"),
        "remote_port": ("remote_port", "remote_address.port"),
        "username": ("username", "process.username"),
    }
    if field in aliases:
        for key in aliases[field]:
            value = event.get(key)
            if value is not None: return value
        if field in {"local_ip", "local_port"} and isinstance(event.get("local_address"), dict):
            return event["local_address"].get("ip" if field == "local_ip" else "port")
        if field in {"remote_ip", "remote_port"} and isinstance(event.get("remote_address"), dict):
            return event["remote_address"].get("ip" if field == "remote_ip" else "port")
        if field in {"process_name", "process_exe", "username"} and isinstance(event.get("process"), dict):
            nested = {"process_name":"name","process_exe":"exe","username":"username"}[field]
            return event["process"].get(nested)
        return None
    return event.get(field)

def _matches(actual, operator, expected):
    if actual is None: return False
    if operator == "equals": return str(actual).casefold() == str(expected).casefold()
    if operator == "contains": return str(expected).casefold() in str(actual).casefold()
    if operator == "starts_with": return str(actual).casefold().startswith(str(expected).casefold())
    if operator == "ends_with": return str(actual).casefold().endswith(str(expected).casefold())
    if operator == "regex":
        import re
        return bool(re.search(str(expected), str(actual), re.IGNORECASE))
    if operator == "in": return str(actual).casefold() in {str(item).casefold() for item in expected}
    if operator in {"greater_than", "less_than"}:
        try:
            left, right = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return left > right if operator == "greater_than" else left < right
    return False

def evaluate_custom_rules(category, events):
    findings = []
    for rule in list_custom_rules():
        if not rule.get("enabled", True) or rule.get("category") != category:
            continue
        for event in events:
            actual = _value(event, rule["field"])
            if not _matches(actual, rule["operator"], rule["value"]):
                continue
            identity = event.get("pid") or event.get("filepath") or event.get("remote_ip") or event.get("raddr", {}).get("ip")
            findings.append({
                "rule_id": rule["rule_id"],
                "title": rule["name"],
                "severity": rule["severity"],
                "category": category,
                "source": f"Custom Rule: {rule['name']}",
                "description": rule.get("description") or f"Custom detection rule matched {rule['field']} {rule['operator']} condition.",
                "evidence": {"matched_field": rule["field"], "matched_value": actual, "expected_value": rule["value"], "event": event},
                "pid": event.get("pid"),
                "filepath": event.get("filepath"),
            })
            break
    return findings

def evaluate_custom_rule_sample(rule, event):
    from detection.custom_rule_manager import validate_rule
    validated = validate_rule(rule)
    actual = _value(event, validated["field"])
    return {"matched": _matches(actual, validated["operator"], validated["value"]), "field": validated["field"], "actual": actual}
