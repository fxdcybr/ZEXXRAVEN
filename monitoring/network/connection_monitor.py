"""Cross-platform snapshot collection for local TCP/UDP sockets."""
import socket
from datetime import datetime, timezone

import psutil


def _safe_process_value(process, attribute):
    try:
        return getattr(process, attribute)()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess,
            OSError, AttributeError):
        return None


def get_process_info(pid):
    if pid is None:
        return None
    try:
        process = psutil.Process(pid)
        return {
            "pid": pid,
            "name": _safe_process_value(process, "name"),
            "exe": _safe_process_value(process, "exe"),
            "username": _safe_process_value(process, "username"),
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return {"pid": pid, "name": None, "exe": None, "username": None}


def normalize_address(address):
    if not address:
        return None
    # psutil returns addr tuples/namedtuples; support both forms.
    ip = getattr(address, "ip", address[0] if len(address) > 0 else None)
    port = getattr(address, "port", address[1] if len(address) > 1 else None)
    return {"ip": str(ip), "port": int(port) if port is not None else None}


def identify_protocol(connection):
    if connection.type == socket.SOCK_STREAM:
        return "TCP"
    if connection.type == socket.SOCK_DGRAM:
        return "UDP"
    return "Unknown"


def identify_ip_version(connection):
    if connection.family == socket.AF_INET:
        return "IPv4"
    if connection.family == socket.AF_INET6:
        return "IPv6"
    return "Unknown"


def normalize_connection(connection, timestamp, process_cache):
    pid = connection.pid
    if pid not in process_cache:
        process_cache[pid] = get_process_info(pid)
    return {
        "timestamp": timestamp,
        "protocol": identify_protocol(connection),
        "ip_version": identify_ip_version(connection),
        "local_address": normalize_address(connection.laddr),
        "remote_address": normalize_address(connection.raddr),
        "status": connection.status or "UNKNOWN",
        "process": process_cache[pid],
    }


def _connection_identity(connection):
    return (
        connection.get("protocol"),
        connection.get("local_address", {}).get("ip"),
        connection.get("local_address", {}).get("port"),
        (connection.get("remote_address") or {}).get("ip"),
        (connection.get("remote_address") or {}).get("port"),
        connection.get("status"),
        (connection.get("process") or {}).get("pid"),
    )


def get_network_connections():
    connections = []
    errors = []
    timestamp = datetime.now(timezone.utc).isoformat()
    process_cache = {}
    seen = set()

    try:
        raw_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.Error, OSError) as error:
        return {"connections": [], "count": 0, "errors": [str(error)]}

    for connection in raw_connections:
        try:
            normalized = normalize_connection(connection, timestamp, process_cache)
            identity = _connection_identity(normalized)
            if identity in seen:
                continue
            seen.add(identity)
            connections.append(normalized)
        except (AttributeError, IndexError, OSError, ValueError, TypeError) as error:
            errors.append(f"Connection normalization failed: {error}")

    return {"connections": connections, "count": len(connections), "errors": errors}
