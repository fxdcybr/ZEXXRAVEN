import fnmatch

from detection.network_intelligence import (
    HIGH_RISK_TOOLS,
    CONTEXTUAL_TOOLS,
    SCANNING_TOOLS,
    PACKET_ANALYSIS_TOOLS,
    MINING_TOOLS,
    SUSPICIOUS_REMOTE_PORTS,
    COMMON_LISTENER_PORTS,
    SUSPICIOUS_PATH_PATTERNS,
    KNOWN_SERVICE_PROCESS_MAP,
)


def normalize_process_name(name):
    if not name:
        return ""

    name = str(name).lower().strip()
    name = name.rsplit("/", 1)[-1]
    name = name.rsplit("\\", 1)[-1]

    if name.endswith(".exe"):
        name = name[:-4]

    return name


def create_finding(rule_id, title, severity, description, connection, category=None):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "description": description,
        "source": "Network Monitoring",
        "category": category or "Network",
        "evidence": connection,
    }


def get_process(connection):
    return connection.get("process") or {}


def get_process_name(connection):
    return normalize_process_name(get_process(connection).get("name"))


def get_remote_port(connection):
    remote = connection.get("remote_address")
    return remote.get("port") if remote else None


def get_local_address(connection):
    return connection.get("local_address") or {}


def get_local_port(connection):
    return get_local_address(connection).get("port")


def detect_high_risk_tool(connection):
    process_name = get_process_name(connection)

    if process_name in HIGH_RISK_TOOLS:
        return create_finding(
            "NET-001",
            "High-Risk Network Tool",
            "High",
            f"Network activity associated with high-risk network tool: {process_name}",
            connection,
            "Suspicious Tool",
        )

    return None


def detect_contextual_tool(connection):
    process_name = get_process_name(connection)

    if process_name in CONTEXTUAL_TOOLS:
        return create_finding(
            "NET-002",
            "Contextual Remote Access or Network Tool",
            "Low",
            f"Network activity associated with contextual tool: {process_name}. "
            "Review whether this software is authorized.",
            connection,
            "Remote Access / Administration",
        )

    return None


def detect_scanning_tool(connection):
    process_name = get_process_name(connection)

    if process_name in SCANNING_TOOLS:
        return create_finding(
            "NET-003",
            "Network Scanning Tool Activity",
            "Low",
            f"Network activity associated with scanning tool: {process_name}. "
            "Tool presence is an indicator only; verify whether the scan was authorized.",
            connection,
            "Network Discovery",
        )

    return None


def detect_packet_analysis_tool(connection):
    process_name = get_process_name(connection)

    if process_name in PACKET_ANALYSIS_TOOLS:
        return create_finding(
            "NET-004",
            "Packet Analysis or Traffic Manipulation Tool",
            "Low",
            f"Network activity associated with traffic analysis tool: {process_name}",
            connection,
            "Network Analysis",
        )

    return None


def detect_mining_tool(connection):
    process_name = get_process_name(connection)

    if process_name in MINING_TOOLS:
        return create_finding(
            "NET-005",
            "Cryptocurrency Mining Tool",
            "High",
            f"Network activity associated with cryptocurrency mining software: {process_name}",
            connection,
            "Resource Hijacking",
        )

    return None


def detect_suspicious_remote_port(connection):
    port = get_remote_port(connection)

    if port in SUSPICIOUS_REMOTE_PORTS:
        return create_finding(
            "NET-006",
            "Connection to Unusual Remote Port",
            "Low",
            f"Connection to port {port}: {SUSPICIOUS_REMOTE_PORTS[port]}. "
            "This port is an investigative indicator, not proof of malicious activity.",
            connection,
            "Suspicious Port",
        )

    return None


def detect_suspicious_executable_path(connection):
    executable = get_process(connection).get("exe")

    if not executable:
        return None

    normalized_path = str(executable).lower().replace("\\", "/")
    suspicious_match = None

    for pattern in SUSPICIOUS_PATH_PATTERNS["linux"]:
        normalized_pattern = pattern.lower().replace("\\", "/")
        normalized_pattern = normalized_pattern.rstrip("/") + "/*"

        if fnmatch.fnmatch(normalized_path, normalized_pattern):
            suspicious_match = pattern
            break

    if not suspicious_match:
        for pattern in SUSPICIOUS_PATH_PATTERNS["windows"]:
            normalized_pattern = pattern.lower().replace("\\", "/")

            if normalized_pattern in normalized_path:
                suspicious_match = pattern
                break

    if suspicious_match:
        return create_finding(
            "NET-007",
            "Network Activity from Unusual Executable Location",
            "Low",
            f"Network activity from executable located in a potentially risky path: {executable}. "
            "Verify the executable's origin and legitimacy.",
            connection,
            "Execution Location",
        )

    return None


def detect_unusual_listener(connection):
    if connection.get("status") != "LISTEN":
        return None

    local = get_local_address(connection)
    local_ip = local.get("ip")
    local_port = get_local_port(connection)

    if local_port is None:
        return None

    wildcard_addresses = {"0.0.0.0", "::", "::0"}

    if local_ip not in wildcard_addresses:
        return None

    if local_port in COMMON_LISTENER_PORTS:
        return None

    return create_finding(
        "NET-008",
        "Unusual Listener Exposed on All Interfaces",
        "Medium",
        f"Listener is bound to {local_ip}:{local_port}, "
        "which is not in the common listener baseline. Verify whether this service is authorized.",
        connection,
        "Exposed Listener",
    )


def detect_service_process_mismatch(connection):
    if connection.get("status") != "LISTEN":
        return None

    local_port = get_local_port(connection)
    expected_processes = KNOWN_SERVICE_PROCESS_MAP.get(local_port)

    if not expected_processes:
        return None

    process_name = get_process_name(connection)

    if not process_name:
        return None

    normalized_expected = {
        normalize_process_name(name)
        for name in expected_processes
    }

    if process_name in normalized_expected:
        return None

    return create_finding(
        "NET-009",
        "Unexpected Process Listening on Service Port",
        "Medium",
        f"Process '{process_name}' is listening on port {local_port}, "
        f"normally associated with: {', '.join(sorted(expected_processes))}. "
        "Verify the service configuration and process identity.",
        connection,
        "Service Process Mismatch",
    )


def analyze_network_connection(connection):
    findings = []

    detectors = (
        detect_high_risk_tool,
        detect_contextual_tool,
        detect_scanning_tool,
        detect_packet_analysis_tool,
        detect_mining_tool,
        detect_suspicious_remote_port,
        detect_suspicious_executable_path,
        detect_unusual_listener,
        detect_service_process_mismatch,
    )

    for detector in detectors:
        finding = detector(connection)

        if finding:
            findings.append(finding)

    return findings


def analyze_network_connections(connections):
    findings = []

    for connection in connections:
        findings.extend(analyze_network_connection(connection))

    return findings
