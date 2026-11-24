import psutil
from datetime import datetime, timezone


def get_running_processes():
    processes = []

    attributes = [
        "pid",
        "ppid",
        "name",
        "username",
        "exe",
        "cmdline",
        "status",
        "create_time",
    ]

    for process in psutil.process_iter(attrs=attributes):
        try:
            info = process.info
            memory_info = process.memory_info()

            created = info.get("create_time")

            processes.append({
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "name": info.get("name"),
                "username": info.get("username"),
                "executable": info.get("exe"),
                "command_line": info.get("cmdline") or [],
                "status": info.get("status"),
                "created": (
                    datetime.fromtimestamp(
                        created, timezone.utc
                    ).isoformat()
                    if created else None
                ),
                "cpu_percent": process.cpu_percent(interval=None),
                "memory_percent": process.memory_percent(),
                "memory_rss_mb": round(
                    memory_info.rss / (1024 * 1024), 2
                ),
            })

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError,
            ValueError,
        ):
            continue

    return processes
