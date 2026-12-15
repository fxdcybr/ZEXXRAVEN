"""Human-readable metadata for ZEXXRAVEN's built-in detection rules.

This catalogue documents the existing detectors; it does not implement detection.
Keep descriptions aligned with the detector implementations.
"""

RULE_CATALOG = {
    "PROC-001": {
        "name": "Sustained High CPU Usage", "category": "Process",
        "description": "Detects a process whose CPU usage remains above the configured threshold across consecutive monitoring samples.",
        "purpose": "Identify unusually CPU-intensive processes that may indicate resource abuse, runaway software, or mining activity.",
        "logic": "Compares per-process CPU usage with the configured threshold and requires repeated high readings before alerting.",
        "example": "A process repeatedly consumes more than the configured CPU percentage.",
        "investigation": ["Inspect the process name, PID, executable path, and parent process.", "Check whether the workload is expected.", "Review related network activity and process history."],
        "response": ["Validate the process owner and workload.", "If unauthorized, follow the Response Center's confirmed termination workflow."]
    },
    "PROC-002": {
        "name": "High Memory Usage", "category": "Process",
        "description": "Detects a process whose memory usage exceeds its configured percentage threshold.",
        "purpose": "Highlight processes consuming an unusually large share of system memory.",
        "logic": "Compares the process memory percentage with the configured threshold.",
        "example": "A process exceeds the configured memory percentage.",
        "investigation": ["Check memory usage over time.", "Identify the executable and owner.", "Determine whether the usage is expected for the application."],
        "response": ["Investigate the process before taking action.", "Do not terminate critical system services without authorization."]
    },
    "PROC-003": {
        "name": "Suspicious Process Name", "category": "Process",
        "description": "Flags processes whose names match the project's configured suspicious-process list.",
        "purpose": "Surface known tools or process names that deserve analyst review.",
        "logic": "Normalizes the process name and compares it with the configured suspicious-name indicators.",
        "example": "A process name matches an entry in the suspicious process list.",
        "investigation": ["Verify the full executable path and file hash.", "Inspect parent process and command line.", "Confirm whether the tool is authorized on this host."],
        "response": ["Treat the name as an indicator, not proof of compromise.", "Contain or terminate only after validating the process."]
    },
    "PROC-004": {
        "name": "Suspicious Execution Path", "category": "Process",
        "description": "Detects processes executing from filesystem locations treated as suspicious by the current path rules.",
        "purpose": "Identify executables launched from writable or temporary locations that may be abused for payload execution.",
        "logic": "Normalizes executable paths and checks them against configured suspicious path patterns.",
        "example": "An executable is launched from a configured temporary or user-writable location.",
        "investigation": ["Verify file ownership, permissions, hash, and origin.", "Inspect command line and parent process.", "Check for associated network connections."],
        "response": ["Preserve evidence before quarantine.", "Quarantine only after confirming the file is not legitimate."]
    },
    "PROC-005": {
        "name": "Suspicious Command-Line Activity", "category": "Process",
        "description": "Flags process command lines containing configured suspicious patterns.",
        "purpose": "Identify command usage patterns that may warrant investigation.",
        "logic": "Checks normalized command-line text against the detector's configured pattern indicators.",
        "example": "A process command line contains a configured suspicious pattern.",
        "investigation": ["Review the complete command line and parent process.", "Identify the user and executable.", "Correlate with file and network events."],
        "response": ["Validate the command in its operational context.", "Do not treat a pattern match alone as confirmation of malicious activity."]
    },
    "NET-001": {
        "name": "High-Risk Network Tool", "category": "Network",
        "description": "Detects network activity associated with tools classified by the project as high risk.",
        "purpose": "Bring potentially dangerous network tooling to the analyst's attention.",
        "logic": "Normalizes the owning process name and checks it against the high-risk tool list.",
        "example": "A connection is associated with a process in the high-risk tool list.",
        "investigation": ["Inspect process identity, command line, and connection endpoints.", "Determine whether the tool is authorized.", "Review related process and event records."],
        "response": ["Confirm the activity and scope before blocking an address or terminating a process."]
    },
    "NET-002": {
        "name": "Contextual Remote Access Tool", "category": "Network",
        "description": "Identifies network activity associated with remote-access or administration tools that can be legitimate or misused.",
        "purpose": "Make dual-use administration activity visible without automatically treating it as malicious.",
        "logic": "Matches the normalized process name against the contextual tools list.",
        "example": "A remote administration utility opens a network connection.",
        "investigation": ["Confirm whether remote administration was approved.", "Check the account, destination, and time of activity."],
        "response": ["Escalate only when the activity is unauthorized or inconsistent with policy."]
    },
    "NET-003": {
        "name": "Network Scanning Tool Activity", "category": "Network",
        "description": "Detects network activity associated with recognized network-scanning tools.",
        "purpose": "Identify discovery and scanning activity that may be authorized testing or reconnaissance.",
        "logic": "Matches the owning process name against the scanning tools list.",
        "example": "A recognized scanner process has an active network connection.",
        "investigation": ["Identify the operator and target range.", "Check whether a scan was scheduled or authorized.", "Correlate with other host activity."],
        "response": ["Confirm authorization before treating scanning activity as an incident."]
    },
    "NET-004": {
        "name": "Packet Analysis or Traffic Manipulation Tool", "category": "Network",
        "description": "Detects network activity associated with packet-analysis or traffic-manipulation tools.",
        "purpose": "Provide visibility into tools that can inspect or alter network traffic.",
        "logic": "Matches the owning process name against the packet-analysis tools list.",
        "example": "A recognized packet-analysis utility owns a network connection.",
        "investigation": ["Confirm the tool's purpose and operator.", "Check whether packet capture or traffic manipulation was approved."],
        "response": ["Preserve relevant logs and investigate unexpected use."]
    },
    "NET-005": {
        "name": "Cryptocurrency Mining Tool", "category": "Network",
        "description": "Detects network activity associated with process names in the configured mining-tools list.",
        "purpose": "Highlight possible unauthorized cryptocurrency mining or resource hijacking.",
        "logic": "Matches the normalized process name against the mining tools list.",
        "example": "A process identified as a mining tool communicates over the network.",
        "investigation": ["Inspect CPU usage, executable hash, command line, and remote endpoints.", "Verify whether mining software is authorized."],
        "response": ["If unauthorized, preserve evidence and use the approved quarantine or termination workflow."]
    },
    "NET-006": {
        "name": "Connection to Unusual Remote Port", "category": "Network",
        "description": "Flags connections to ports listed as unusual remote-port indicators.",
        "purpose": "Highlight uncommon destination ports for contextual review.",
        "logic": "Checks the remote port against the project's suspicious remote-port mapping.",
        "example": "A process connects to a destination port present in the indicator mapping.",
        "investigation": ["Identify the destination service and process.", "Check destination reputation and business purpose.", "Remember that a port match is not proof of malicious activity."],
        "response": ["Block only when the destination is confirmed unauthorized."]
    },
    "NET-007": {
        "name": "Network Activity from Unusual Executable Location", "category": "Network",
        "description": "Flags network connections owned by executables located in configured unusual paths.",
        "purpose": "Correlate network activity with potentially suspicious executable locations.",
        "logic": "Normalizes the executable path and matches it against configured Linux and Windows path patterns.",
        "example": "A process running from a configured unusual path opens a connection.",
        "investigation": ["Verify executable path, ownership, permissions, and hash.", "Inspect destination and process ancestry."],
        "response": ["Investigate the executable before quarantine or process termination."]
    },
    "NET-008": {
        "name": "Unusual Listener Exposed on All Interfaces", "category": "Network",
        "description": "Detects listening sockets bound to wildcard addresses on ports outside the common-listener baseline.",
        "purpose": "Identify services unexpectedly exposed on all network interfaces.",
        "logic": "Checks LISTEN state, wildcard local address, and whether the local port is absent from the common listener list.",
        "example": "A service listens on 0.0.0.0 or :: using a port not in the common listener baseline.",
        "investigation": ["Identify the owning process and service.", "Confirm whether external exposure is intended.", "Review firewall policy."],
        "response": ["Restrict exposure through approved firewall or service configuration changes."]
    },
    "NET-009": {
        "name": "Unexpected Process Listening on Service Port", "category": "Network",
        "description": "Detects a listener whose process name does not match the expected process mapping for a known service port.",
        "purpose": "Identify possible service impersonation or unexpected process bindings.",
        "logic": "For mapped service ports, compares the normalized listener process name with the expected process-name set.",
        "example": "An unrecognized process listens on a port normally associated with another service.",
        "investigation": ["Verify the process executable, PID, owner, and service configuration.", "Check whether the port mapping is appropriate for this host."],
        "response": ["Investigate before stopping the service; legitimate deployments may use nonstandard process names."]
    },
    "NET-010": {
        "name": "Inbound TCP Port Scan Detection", "category": "Network",
        "description": "Detects a source that sends initial TCP SYN packets to multiple distinct local ports within a configurable time window.",
        "purpose": "Identify rapid port-enumeration behaviour against the monitored host, including attempts to closed ports.",
        "logic": "Counts distinct destination TCP ports per source and destination IP pair within a rolling time window. A finding is raised when the configured threshold is reached.",
        "example": "One source sends TCP SYN packets to at least eight distinct ports on this host within ten seconds.",
        "investigation": ["Verify the source IP and whether the scan was authorized.", "Review the destination ports and corresponding host services.", "Correlate with firewall, authentication, and endpoint events."],
        "response": ["Treat the event as scanning behaviour, not proof of compromise.", "Block the source only when the activity is unauthorized and blocking is approved."]
    },
    "FIM-001": {
        "name": "Monitored File Modified", "category": "File Integrity",
        "description": "Detects a content change to a file tracked by the File Integrity Monitoring baseline.",
        "purpose": "Identify unexpected changes to files selected for integrity monitoring.",
        "logic": "Compares the newly calculated SHA-256 hash with the previously recorded in-memory baseline and records a change when they differ.",
        "example": "A monitored configuration or application file receives different content.",
        "investigation": ["Compare previous and current hashes.", "Review the file owner, permissions, and change window.", "Determine whether the change was authorized."],
        "response": ["Restore from a trusted source only after confirming the expected file state."]
    },
    "FIM-002": {
        "name": "Monitored File Deleted", "category": "File Integrity",
        "description": "Detects deletion of a file that was tracked by the active File Integrity Monitoring baseline.",
        "purpose": "Identify removal of monitored files that may affect system integrity or availability.",
        "logic": "Uses the tracked file hash when a monitored file deletion event is received.",
        "example": "A monitored file disappears from its watched location.",
        "investigation": ["Confirm the file path and previous hash.", "Check package-manager and administrative activity.", "Determine whether deletion was expected."],
        "response": ["Restore only from a trusted backup after validating the host's state."]
    },
    "FIM-003": {
        "name": "Monitored File Modified While Offline", "category": "File Integrity",
        "description": "Detects a monitored file whose SHA-256 hash changed between the previous stored baseline and the next baseline scan.",
        "purpose": "Identify file changes that occurred while ZEXXRAVEN was not running.",
        "logic": "During baseline establishment, compares the stored hash with the current file hash and creates an offline-change finding when they differ.",
        "example": "A monitored file has a different hash after the agent restarts.",
        "investigation": ["Compare the stored and current hashes.", "Review host change records for the offline interval.", "Validate the file's origin."],
        "response": ["Preserve both hash values and investigate before restoring or quarantining."]
    },
    "FIM-004": {
        "name": "Monitored File Deleted While Offline", "category": "File Integrity",
        "description": "Detects a previously monitored file missing when the next baseline scan runs.",
        "purpose": "Identify deletions that occurred while ZEXXRAVEN was stopped.",
        "logic": "Compares previously stored monitored-file records with files discovered during baseline establishment and marks missing records as deleted.",
        "example": "A previously monitored file is absent after the agent restarts.",
        "investigation": ["Verify the previous path and hash.", "Check administrative and package-management activity during downtime."],
        "response": ["Restore only after confirming the file is required and a trusted copy is available."]
    },
}


def get_rule_catalog():
    """Return defensive copies of the built-in rule metadata."""
    return {rule_id: {**metadata, "investigation": list(metadata["investigation"]), "response": list(metadata["response"])}
            for rule_id, metadata in RULE_CATALOG.items()}


def get_rule_details(rule_id):
    metadata = RULE_CATALOG.get(rule_id)
    if metadata is None:
        return None
    return {**metadata, "rule_id": rule_id,
            "investigation": list(metadata["investigation"]), "response": list(metadata["response"])}
