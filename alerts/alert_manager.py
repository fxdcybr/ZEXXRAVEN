import json
import hashlib
from datetime import datetime, timezone
from contextlib import closing

from database.db import get_connection
from alerts.event_manager import log_event

ALERT_STATUSES = {"New", "Investigating", "Resolved"}
ALERT_SEVERITIES = {"Informational", "Info", "Low", "Medium", "High", "Critical"}


def _timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _alert_source(finding):
    source = finding.get("source")
    if source:
        return str(source)
    return (
        f"{finding.get('process_name', 'Unknown process')} "
        f"(PID: {finding.get('pid', 'Unknown')})"
    )


def _fingerprint(title, source, severity, rule_id):
    raw = "|".join((str(title), str(source), str(severity), str(rule_id or "")))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def save_alert(finding):
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dictionary")

    timestamp = finding.get("timestamp") or _timestamp()
    title = str(finding.get("title") or "Untitled Alert")
    severity = str(finding.get("severity") or "Informational")
    source = _alert_source(finding)
    rule_id = finding.get("rule_id")
    category = finding.get("category") or (
        str(rule_id).split("-")[0] if rule_id else "General"
    )
    fingerprint = _fingerprint(title, source, severity, rule_id)
    evidence = json.dumps(finding.get("evidence", {}), indent=2, default=str)
    description = (
        f"{finding.get('description', '')}\n\nEvidence: {evidence}"
    )

    with closing(get_connection()) as connection:
        with connection:
            existing = connection.execute(
                """
                SELECT id FROM alerts
                WHERE status IN ('New', 'Investigating')
                  AND (
                    (rule_id = ? AND title = ? AND source = ? AND severity = ?)
                    OR (rule_id IS NULL AND title = ? AND source = ? AND severity = ?)
                  )
                ORDER BY id DESC LIMIT 1
                """,
                (rule_id, title, source, severity, title, source, severity),
            ).fetchone()

            if existing:
                alert_id = existing["id"]
                duplicate = True
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO alerts (
                        timestamp, title, description, severity, source,
                        status, rule_id, category
                    )
                    VALUES (?, ?, ?, ?, ?, 'New', ?, ?)
                    """,
                    (timestamp, title, description, severity, source, rule_id, category),
                )
                alert_id = cursor.lastrowid
                duplicate = False

    log_event(
        "alert_duplicate_suppressed" if duplicate else "alert_created",
        (
            f"Duplicate alert suppressed: {title}"
            if duplicate else f"Alert created: {title}"
        ),
        severity=severity,
        source=source,
        details={"title": title, "duplicate": duplicate},
        alert_id=alert_id,
        rule_id=rule_id,
        category=category,
    )
    return {"alert_id": alert_id, "duplicate": duplicate}


def get_alerts(status=None, severity=None, category=None, source=None,
               rule_id=None, search=None, limit=500):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")

    clauses = []
    parameters = []
    for column, value in (
        ("status", status),
        ("severity", severity),
        ("category", category),
        ("source", source),
        ("rule_id", rule_id),
    ):
        if value is not None and value != "":
            clauses.append(f"{column} = ?")
            parameters.append(value)
    if search:
        clauses.append("(title LIKE ? OR description LIKE ? OR source LIKE ?)")
        parameters.extend([f"%{search}%", f"%{search}%", f"%{search}%"])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(get_connection()) as connection:
        rows = connection.execute(
            f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?",
            (*parameters, limit),
        ).fetchall()
        return [dict(row) for row in rows]


def get_alert(alert_id):
    with closing(get_connection()) as connection:
        row = connection.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        return dict(row) if row else None


def update_alert_status(alert_id, new_status):
    if not isinstance(new_status, str) or new_status not in ALERT_STATUSES:
        raise ValueError(f"Invalid status: {new_status}")

    timestamp = _timestamp()
    with closing(get_connection()) as connection:
        with connection:
            row = connection.execute(
                "SELECT title, source, severity, rule_id, category, status "
                "FROM alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
            if not row:
                return False
            acknowledged_at = timestamp if new_status == "Investigating" else None
            resolved_at = timestamp if new_status == "Resolved" else None
            connection.execute(
                """
                UPDATE alerts
                SET status = ?,
                    acknowledged_at = CASE
                        WHEN ? = 'Investigating' THEN COALESCE(acknowledged_at, ?)
                        WHEN ? = 'New' THEN NULL
                        ELSE acknowledged_at END,
                    resolved_at = ?
                WHERE id = ?
                """,
                (
                    new_status, new_status, timestamp, new_status,
                    resolved_at, alert_id,
                ),
            )

    log_event(
        "alert_status_changed",
        f"Alert {alert_id} status changed from {row['status']} to {new_status}",
        severity=row["severity"],
        source=row["source"],
        details={"previous_status": row["status"], "new_status": new_status},
        alert_id=alert_id,
        rule_id=row["rule_id"],
        category=row["category"],
    )
    return True


def acknowledge_alert(alert_id):
    return update_alert_status(alert_id, "Investigating")


def get_alert_count(status=None):
    with closing(get_connection()) as connection:
        if status:
            return connection.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = ?", (status,)
            ).fetchone()[0]
        return connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
