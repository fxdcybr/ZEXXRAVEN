import platform
import re

from detection.rule_config import get_rule_threshold

_cpu_high_counts = {}
_cpu_alerted = set()

SUSPICIOUS_PROCESS_NAMES = {
    "nc",
    "ncat",
    "netcat",
    "socat",
    "xmrig",
    "cryptominer",
}

SUSPICIOUS_LINUX_PATHS = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
)

SUSPICIOUS_COMMAND_PATTERNS = [
    re.compile(r"\bbash\s+-i\b"),
    re.compile(r"\bnc(?:at)?\s+.*(?:-e|-c)\s+"),
    re.compile(r"\bnetcat\s+.*(?:-e|-c)\s+"),
    re.compile(r"\bsocat\s+.*exec:"),
    re.compile(r"\bpython(?:3)?\s+-c\s+.*(?:socket|subprocess)"),
    re.compile(r"\bperl\s+-e\s+.*socket"),
    re.compile(r"\bphp\s+-r\s+.*(?:socket|fsockopen)"),
]


def create_finding(rule_id, severity, title, description, process, evidence):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "description": description,
        "pid": process.get("pid"),
        "process_name": process.get("name") or "unknown",
        "evidence": evidence,
    }


def analyze_processes(processes):
    findings = []
    is_linux = platform.system() == "Linux"
    active_process_keys = set()

    for process in processes:
        pid = process.get("pid")
        name = (process.get("name") or "").lower()
        executable = (process.get("executable") or "").lower()
        command_line = process.get("command_line") or []
        command_text = " ".join(command_line).lower() if isinstance(
            command_line, list
        ) else str(command_line).lower()

        cpu = process.get("cpu_percent") or 0
        memory = process.get("memory_percent") or 0
        created = process.get("created")

        if pid == 0 or name == "system idle process":
            continue

        process_key = (pid, created)
        active_process_keys.add(process_key)

        # PROC-001: Sustained high CPU usage
        if cpu >= get_rule_threshold("PROC-001", 80):
            _cpu_high_counts[process_key] = (
                _cpu_high_counts.get(process_key, 0) + 1
            )

            if (
                _cpu_high_counts[process_key] >= 3
                and process_key not in _cpu_alerted
            ):
                _cpu_alerted.add(process_key)
                findings.append(create_finding(
                    "PROC-001",
                    "High",
                    "Sustained High CPU Usage",
                    f"Process {name} has maintained high CPU usage across multiple monitoring samples.",
                    process,
                    {
                        "cpu_percent": cpu,
                        "consecutive_samples": _cpu_high_counts[process_key],
                    },
                ))
        else:
            _cpu_high_counts.pop(process_key, None)
            _cpu_alerted.discard(process_key)

        # PROC-002: High memory usage
        if memory >= get_rule_threshold("PROC-002", 20):
            findings.append(create_finding(
                "PROC-002",
                "Medium",
                "High Memory Usage",
                f"Process {name} is consuming a large amount of system memory.",
                process,
                {"memory_percent": memory},
            ))

        # PROC-003: Suspicious process name
        if name in SUSPICIOUS_PROCESS_NAMES:
            findings.append(create_finding(
                "PROC-003",
                "Medium",
                "Potentially Suspicious Process",
                f"Process name '{name}' requires investigation.",
                process,
                {"process_name": name},
            ))

        # PROC-004: Linux process executing from suspicious location
        if is_linux and executable:
            if any(path in executable for path in SUSPICIOUS_LINUX_PATHS):
                findings.append(create_finding(
                    "PROC-004",
                    "High",
                    "Process Executing From Suspicious Location",
                    f"Process {name} is executing from a potentially suspicious directory.",
                    process,
                    {"executable": executable},
                ))

        # PROC-005: Suspicious command-line pattern
        if command_text:
            matched_patterns = [
                pattern.pattern
                for pattern in SUSPICIOUS_COMMAND_PATTERNS
                if pattern.search(command_text)
            ]

            if matched_patterns:
                findings.append(create_finding(
                    "PROC-005",
                    "High",
                    "Suspicious Command-Line Activity",
                    f"Process {name} contains a potentially suspicious command-line pattern.",
                    process,
                    {
                        "command_line": command_text,
                        "matched_patterns": matched_patterns,
                    },
                ))

    # Remove stale process records and prevent PID reuse contamination
    for process_key in list(_cpu_high_counts):
        if process_key not in active_process_keys:
            _cpu_high_counts.pop(process_key, None)
            _cpu_alerted.discard(process_key)

    return findings
