import psutil
import time
from datetime import datetime

def get_running_processes():
    processes = []
    process_objects = []

    # Collect process objects and initialize CPU measurements
    for process in psutil.process_iter():
        try:
            process.cpu_percent(interval=None)
            process_objects.append(process)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    # Allow time for CPU measurements
    time.sleep(0.1)

    # Collect process information
    for process in process_objects:
        try:
            process_info = process.as_dict(attrs=[
                "pid",
                "name",
                "username",
                "exe",
                "cmdline",
                "status",
                "create_time"
            ])

            memory_info = process.memory_info()

            processes.append({
                "pid": process_info["pid"],
                "name": process_info["name"],
                "username": process_info["username"],
                "executable": process_info["exe"],
                "command_line": process_info["cmdline"],
                "status": process_info["status"],
                "created": datetime.fromtimestamp(
                    process_info["create_time"]
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "cpu_percent": process.cpu_percent(interval=None),
                "memory_percent": process.memory_percent(),
                "memory_rss_mb": round(
                    memory_info.rss / (1024 * 1024), 2
                )
            })

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return processes