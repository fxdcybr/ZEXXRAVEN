import hashlib
from datetime import datetime, timezone

from alerts.alert_manager import save_alert
from detection.network_rules import analyze_network_connections
from detection.process_rules import analyze_processes
from detection.custom_rule_engine import evaluate_custom_rules
from detection.rule_config import (
    get_rule_config,
    is_rule_enabled,
)

SEVERITY_LEVELS = ("Informational", "Low", "Medium", "High", "Critical")
SEVERITY_ALIASES = {"INFO": "Informational", "INFORMATIONAL": "Informational"}

FIM_RULES = {
    "File Integrity Change Detected": "FIM-001",
    "Monitored File Deleted": "FIM-002",
    "File Integrity Change Detected While Offline": "FIM-003",
    "Monitored File Deleted While Offline": "FIM-004",
}


def normalize_severity(severity):
    value = str(severity or "Informational").strip()
    normalized = SEVERITY_ALIASES.get(value.upper(), value.title())
    return normalized if normalized in SEVERITY_LEVELS else "Informational"


def _infer_rule_id(finding):
    if finding.get("rule_id"):
        return str(finding["rule_id"])
    title = finding.get("title", "")
    if title in FIM_RULES:
        return FIM_RULES[title]
    return "GEN-001"


def _identify_source(finding):
    source = finding.get("source")
    evidence = finding.get("evidence") or {}
    if source and source != "Network Monitoring":
        return str(source)
    process = evidence.get("process") or {}
    pid = finding.get("pid") or process.get("pid")
    process_name = finding.get("process_name") or process.get("name")
    remote = evidence.get("remote_address") or {}
    remote_ip = remote.get("ip")
    remote_port = remote.get("port")
    if source == "Network Monitoring":
        if pid is not None:
            label = process_name or "Unknown process"
            destination = f" -> {remote_ip}:{remote_port}" if remote_ip else ""
            return f"Network Monitoring: {label} (PID: {pid}){destination}"
        if remote_ip:
            return f"Network Monitoring: {remote_ip}:{remote_port}"
        return "Network Monitoring"
    if pid is not None:
        label = process_name or "Unknown process"
        return f"Process Monitoring: {label} (PID: {pid})"
    filepath = evidence.get("filepath") or finding.get("filepath")
    if filepath:
        return f"File Integrity Monitoring: {filepath}"
    return str(finding.get("category") or "Detection Engine")


def normalize_finding(finding):
    if not isinstance(finding, dict):
        raise TypeError("Each detection finding must be a dictionary")
    normalized = finding.copy()
    normalized["rule_id"] = _infer_rule_id(normalized)
    rule_config = get_rule_config(normalized["rule_id"])
    normalized["severity"] = normalize_severity(
        rule_config.get("severity", normalized.get("severity"))
    )
    normalized["timestamp"] = normalized.get("timestamp") or datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")
    normalized["source"] = _identify_source(normalized)
    normalized["category"] = normalized.get("category") or normalized["rule_id"].split("-")[0]
    normalized["description"] = str(normalized.get("description") or "No description provided.")
    normalized["title"] = str(normalized.get("title") or "Untitled Detection")
    normalized["evidence"] = {
        **(normalized.get("evidence") or {}),
        "rule_id": normalized["rule_id"],
        "detection_timestamp": normalized["timestamp"],
        "category": normalized["category"],
    }
    return normalized


def _correlation_key(finding):
    evidence = finding.get("evidence") or {}
    process = evidence.get("process") or {}
    pid = finding.get("pid") or evidence.get("pid") or process.get("pid")
    filepath = evidence.get("filepath") or finding.get("filepath")
    remote = evidence.get("remote_address") or {}
    remote_ip = remote.get("ip") or evidence.get("remote_ip")
    identity = None
    if pid is not None:
        identity = f"pid:{pid}"
    elif filepath:
        identity = f"file:{filepath}"
    elif remote_ip:
        identity = f"ip:{remote_ip}"
    if not identity:
        return None
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]


def correlate_findings(findings):
    grouped = {}
    for finding in findings:
        key = _correlation_key(finding)
        if key:
            grouped.setdefault(key, []).append(finding)
    for correlation_id, related in grouped.items():
        if len(related) < 2:
            continue
        related_rule_ids = sorted({item["rule_id"] for item in related})
        for finding in related:
            finding["correlation_id"] = correlation_id
            finding["related_rule_ids"] = related_rule_ids
            finding["evidence"] = {
                **finding.get("evidence", {}),
                "correlation_id": correlation_id,
                "related_rule_ids": related_rule_ids,
            }
    return findings


def process_findings(findings, persist=True):
    findings = list(findings)
    fim_events = []
    for item in findings:
        if str(item.get("category", "")).casefold() in {"fim", "file integrity"} or "filepath" in (item.get("evidence") or {}):
            evidence = item.get("evidence") or {}
            fim_events.append({
                "title": item.get("title"), "source": item.get("source"),
                "description": item.get("description"),
                "filepath": evidence.get("filepath") or item.get("filepath"),
                "event": item.get("title"),
            })
    if fim_events:
        findings.extend(evaluate_custom_rules("File Integrity", fim_events))
    normalized = []
    disabled = 0
    for finding in findings:
        item = normalize_finding(finding)
        if not is_rule_enabled(item["rule_id"]):
            disabled += 1
            continue
        normalized.append(item)

    correlate_findings(normalized)
    alert_results = []
    if persist:
        for finding in normalized:
            result = save_alert(finding)
            alert_results.append({
                "alert_id": result["alert_id"],
                "duplicate": result["duplicate"],
                "finding": finding,
            })

    return {
        "findings": normalized,
        "findings_detected": len(normalized),
        "rules_disabled": disabled,
        "new_alerts_created": sum(not item["duplicate"] for item in alert_results),
        "duplicates_suppressed": sum(item["duplicate"] for item in alert_results),
        "alerts": alert_results,
    }


def run_detection(processes=None, connections=None, file_findings=None, network_findings=None, persist=True):
    processes = processes or []
    connections = connections or []
    file_findings = file_findings or []
    network_findings = network_findings or []
    findings = []
    if processes:
        findings.extend(analyze_processes(processes))
        findings.extend(evaluate_custom_rules("Process", processes))
    if connections:
        findings.extend(analyze_network_connections(connections))
        findings.extend(evaluate_custom_rules("Network", connections))
    findings.extend(network_findings)
    findings.extend(file_findings)
    result = process_findings(findings, persist=persist)
    result["processes_analyzed"] = len(processes)
    result["connections_analyzed"] = len(connections)
    result["sources_analyzed"] = [
        source for source, count in (
            ("process", len(processes)),
            ("network", len(connections)),
            ("network_packet", len(network_findings)),
            ("file", len(file_findings)),
        ) if count
    ]
    return result
