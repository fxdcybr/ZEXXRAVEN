import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Operating system
OS_NAME = os.name

# File Integrity Monitoring
MONITORED_DIRECTORIES = [
    Path.home() / "Documents",
    Path.home() / "Desktop",
]

EXCLUDED_DIRECTORIES = [
    ".git",
    ".venv",
    "__pycache__",
    "node_modules",
]

FIM_ENABLED = True

# Monitoring
PROCESS_MONITOR_INTERVAL = 5
FILE_MONITOR_RECURSIVE = True