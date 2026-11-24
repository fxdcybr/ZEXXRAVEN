import psutil
import socket
from datetime import datetime, timezone


def get_process_info(pid):
    if pid is None:
        return None

    try:
        process = psutil.Process(pid)
        return {
            "pid": pid,
            "name": process.name(),
            "exe": process.exe(),
            "username": process.username()
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return {
            "pid": pid,
            "name": None,
            "exe": None,
            "username": None
        }


def normalize_address(address):
    if not address:
        return None

    return {
        "ip": address.ip,
        "port": address.port
    }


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
        "process": process_cache[pid]
    }


def get_network_connections():
    connections = []
    errors = []

    timestamp = datetime.now(timezone.utc).isoformat()
    process_cache = {}

    try:
        raw_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.Error, OSError) as error:
        return {
            "connections": [],
            "count": 0,
            "errors": [str(error)]
        }

    for connection in raw_connections:
        try:
            normalized = normalize_connection(
                connection,
                timestamp,
                process_cache
            )
            connections.append(normalized)

        except (AttributeError, OSError, ValueError, TypeError) as error:
            errors.append(f"Connection normalization failed: {error}")

    return {
        "connections": connections,
        "count": len(connections),
        "errors": errors
    }
