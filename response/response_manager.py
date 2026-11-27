import ipaddress
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from alerts.event_manager import log_event
from database.db import get_connection

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QUARANTINE_DIR = PROJECT_ROOT / "data" / "quarantine"


def _timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _record_action(action_type, target, result, details=None):
    payload = json.dumps(details or {}, sort_keys=True, default=str)
    with get_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO response_actions (timestamp, action_type, target, result, details) VALUES (?, ?, ?, ?, ?)",
            (_timestamp(), action_type, str(target), result, payload),
        )
        action_id = cursor.lastrowid
    try:
        log_event(
            event_type="Response Action",
            description=f"{action_type}: {result}",
            severity="Informational" if result == "Success" else "Medium",
            source="Incident Response",
            details={"action_id": action_id, "target": str(target), **(details or {})},
            category="RESPONSE",
        )
    except Exception:
        # The primary response audit record remains persisted even if event logging fails.
        pass
    return action_id


def _require_confirmation(confirm):
    if confirm is not True:
        raise ValueError("Explicit confirmation is required (confirm=true)")


def terminate_process(pid, confirm=False):
    _require_confirmation(confirm)
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        raise ValueError("pid must be an integer greater than 1")
    if os.name != "posix":
        raise OSError("Process termination is supported only on Linux")
    if pid == os.getpid():
        raise ValueError("ZEXXRAVEN cannot terminate its own process")
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        raise ValueError(f"Process {pid} does not exist")
    except PermissionError:
        raise PermissionError(f"Insufficient permission to terminate process {pid}")
    action_id = _record_action("process_terminate", pid, "Success", {"signal": "SIGTERM"})
    return {"action_id": action_id, "action": "process_terminate", "target": pid, "result": "Success", "signal": "SIGTERM"}


def _quarantine_dir():
    configured = os.getenv("ZEXXRAVEN_QUARANTINE_DIR")
    path = Path(configured).expanduser() if configured else DEFAULT_QUARANTINE_DIR
    return path.resolve()


def quarantine_file(filepath, confirm=False):
    _require_confirmation(confirm)
    source = Path(filepath).expanduser()
    if not source.is_absolute():
        raise ValueError("filepath must be an absolute path")
    if source.is_symlink():
        raise ValueError("Symbolic links cannot be quarantined")
    source = source.resolve(strict=True)
    if not source.is_file():
        raise ValueError("Only regular files can be quarantined")
    quarantine = _quarantine_dir()
    if source == quarantine or quarantine in source.parents:
        raise ValueError("File is already inside the quarantine directory")
    quarantine.mkdir(parents=True, exist_ok=True)
    destination = quarantine / f"{uuid.uuid4().hex}_{source.name}"
    original_mode = source.stat().st_mode
    shutil.move(str(source), str(destination))
    try:
        destination.chmod(0o600)
    except OSError:
        pass
    details = {
        "original_path": str(source),
        "quarantine_path": str(destination),
        "original_mode": original_mode,
        "sha256": _sha256(destination),
    }
    action_id = _record_action("file_quarantine", str(source), "Success", details)
    return {"action_id": action_id, "action": "file_quarantine", "target": str(source), "quarantine_path": str(destination), "sha256": details["sha256"], "result": "Success"}


def _sha256(path):
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def restore_quarantined_file(action_id, confirm=False):
    _require_confirmation(confirm)
    if not isinstance(action_id, int) or isinstance(action_id, bool) or action_id < 1:
        raise ValueError("action_id must be a positive integer")
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM response_actions WHERE id = ? AND action_type = 'file_quarantine'",
            (action_id,),
        ).fetchone()
    if row is None:
        raise ValueError("Quarantine action not found")
    try:
        details = json.loads(row["details"] or "{}")
    except (TypeError, json.JSONDecodeError):
        raise ValueError("Quarantine record contains invalid metadata")
    source = Path(details.get("quarantine_path", ""))
    destination = Path(details.get("original_path", ""))
    if not source.is_file() or not destination.is_absolute():
        raise ValueError("Quarantined file or original path is unavailable")
    if destination.exists():
        raise FileExistsError("Original path already exists; refusing to overwrite it")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))
    try:
        destination.chmod(int(details.get("original_mode", 0o600)) & 0o777)
    except (OSError, TypeError, ValueError):
        pass
    restore_id = _record_action(
        "file_restore", destination, "Success",
        {"quarantine_action_id": action_id, "restored_path": str(destination)},
    )
    return {"action_id": restore_id, "action": "file_restore", "target": str(destination), "result": "Success"}


def block_network_ip(address, confirm=False, unblock=False):
    _require_confirmation(confirm)
    # Validate user input before checking platform support so malformed IPs
    # consistently raise ValueError on every operating system.
    ip = ipaddress.ip_address(address)
    if os.name != "posix":
        raise OSError("Firewall actions are supported only on Linux")
    binary = "iptables" if ip.version == 4 else "ip6tables"
    executable = shutil.which(binary)
    if not executable:
        raise OSError(f"{binary} is not installed; no firewall change was made")
    operation = "-D" if unblock else "-I"
    command = [executable, operation, "OUTPUT", "-d", str(ip), "-j", "DROP"]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "Firewall command failed").strip()
        raise OSError(message[:500])
    action = "network_unblock" if unblock else "network_block"
    action_id = _record_action(action, str(ip), "Success", {"firewall": binary, "command": command})
    return {"action_id": action_id, "action": action, "target": str(ip), "firewall": binary, "result": "Success"}


def get_response_actions(limit=100):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM response_actions ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    results = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item["details"] or "{}")
        except (TypeError, json.JSONDecodeError):
            item["details"] = {}
        results.append(item)
    return results
