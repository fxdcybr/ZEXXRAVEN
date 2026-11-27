from contextlib import closing
from database.db import get_connection
from alerts.alert_manager import get_alerts
from alerts.event_manager import get_events
from monitoring.processes.process_monitor import get_running_processes
from monitoring.network.connection_monitor import get_network_connections


def get_dashboard_summary():
    with closing(get_connection()) as connection:
        alert_counts = {
            row["severity"]: row["total"]
            for row in connection.execute(
                "SELECT severity, COUNT(*) AS total FROM alerts GROUP BY severity"
            ).fetchall()
        }
        status_counts = {
            row["status"]: row["total"]
            for row in connection.execute(
                "SELECT status, COUNT(*) AS total FROM alerts GROUP BY status"
            ).fetchall()
        }
        monitored_files = connection.execute(
            "SELECT COUNT(*) FROM monitored_files WHERE status = 'Monitored'"
        ).fetchone()[0]
        total_alerts = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        total_events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        response_actions = connection.execute("SELECT COUNT(*) FROM response_actions").fetchone()[0]
    processes = get_running_processes()
    network = get_network_connections()
    return {
        "alerts": {
            "total": total_alerts,
            "critical": alert_counts.get("Critical", 0),
            "high": alert_counts.get("High", 0),
            "medium": alert_counts.get("Medium", 0),
            "low": alert_counts.get("Low", 0),
            "informational": alert_counts.get("Informational", alert_counts.get("Info", 0)),
            "by_status": status_counts,
        },
        "processes": {"active": len(processes)},
        "network": {"connections": network.get("count", len(network.get("connections", []))), "errors": network.get("errors", [])},
        "files": {"monitored": monitored_files},
        "events": {"total": total_events},
        "response": {"total_actions": response_actions},
        "recent_alerts": get_alerts(limit=8),
        "recent_events": get_events(limit=8),
    }


def get_file_activity(limit=100):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    with closing(get_connection()) as connection:
        rows = connection.execute(
            "SELECT * FROM events WHERE source = 'File Integrity Monitoring' "
            "ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    import json
    results = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.get("details") or "{}")
        except (TypeError, json.JSONDecodeError):
            item["details"] = {}
        results.append(item)
    return results


def get_monitored_files(limit=200):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    with closing(get_connection()) as connection:
        rows = connection.execute(
            "SELECT * FROM monitored_files ORDER BY last_modified DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]
