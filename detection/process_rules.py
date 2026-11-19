import platform

_cpu_high_counts = {}

def analyze_processes(processes):
    findings = []
    is_linux = platform.system() == "Linux"

    suspicious_names = {
        "nc",
        "ncat",
        "netcat",
        "socat",
        "xmrig",
        "cryptominer"
    }

    suspicious_linux_paths = (
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/"
    )

    for process in processes:
        pid = process.get("pid")
        name = (process.get("name") or "").lower()
        executable = (process.get("executable") or "").lower()
        cpu = process.get("cpu_percent", 0) or 0
        memory = process.get("memory_percent", 0) or 0
        created = process.get("created")

        # Ignore Windows System Idle Process
        if pid == 0 or name == "system idle process":
            continue

        # Identify a process instance to avoid PID reuse issues
        process_key = (pid, created)

        # Rule 1: Sustained high CPU usage
        if cpu >= 80:
            _cpu_high_counts[process_key] = (
                _cpu_high_counts.get(process_key, 0) + 1
            )

            if _cpu_high_counts[process_key] == 3:
                findings.append({
                    "rule_id": "PROC-001",
                    "severity": "High",
                    "title": "Sustained High CPU Usage",
                    "description": (
                        f"Process {name} has maintained high CPU usage "
                        "across multiple monitoring samples."
                    ),
                    "pid": pid,
                    "process_name": name,
                    "evidence": {
                        "cpu_percent": cpu,
                        "consecutive_samples": 3
                    }
                })
        else:
            _cpu_high_counts[process_key] = 0

        # Rule 2: High memory usage
        if memory >= 20:
            findings.append({
                "rule_id": "PROC-002",
                "severity": "Medium",
                "title": "High Memory Usage",
                "description": (
                    f"Process {name} is consuming a large amount "
                    "of system memory."
                ),
                "pid": pid,
                "process_name": name,
                "evidence": {
                    "memory_percent": memory
                }
            })

        # Rule 3: Potentially suspicious process name
        if name in suspicious_names:
            findings.append({
                "rule_id": "PROC-003",
                "severity": "Medium",
                "title": "Potentially Suspicious Process",
                "description": (
                    f"Process name '{name}' requires investigation."
                ),
                "pid": pid,
                "process_name": name,
                "evidence": {
                    "process_name": name
                }
            })

        # Rule 4: Linux process executing from suspicious locations
        if is_linux and executable:
            if any(path in executable for path in suspicious_linux_paths):
                findings.append({
                    "rule_id": "PROC-004",
                    "severity": "High",
                    "title": "Process Executing From Suspicious Location",
                    "description": (
                        f"Process {name} is executing from a "
                        "potentially suspicious directory."
                    ),
                    "pid": pid,
                    "process_name": name,
                    "evidence": {
                        "executable": executable
                    }
                })

    return findings