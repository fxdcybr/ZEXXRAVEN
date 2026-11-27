import json
from datetime import datetime, timezone
from contextlib import closing

from database.db import get_connection


def _timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_event(event_type, description, severity="Informational", source=None,
              details=None, alert_id=None, rule_id=None, category=None):
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_type must be a non-empty string")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("description must be a non-empty string")

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.execute(
                """
                INSERT INTO events (
                    timestamp, event_type, severity, source, description,
                    details, alert_id, rule_id, category
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _timestamp(), event_type.strip(), severity, source,
                    description.strip(),
                    json.dumps(details or {}, sort_keys=True, default=str),
                    alert_id, rule_id, category,
                ),
            )
            return cursor.lastrowid


def get_events(event_type=None, severity=None, source=None, alert_id=None,
               rule_id=None, search=None, limit=100):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")

    clauses = []
    parameters = []
    for column, value in (
        ("event_type", event_type),
        ("severity", severity),
        ("source", source),
        ("alert_id", alert_id),
        ("rule_id", rule_id),
    ):
        if value is not None and value != "":
            clauses.append(f"{column} = ?")
            parameters.append(value)
    if search:
        clauses.append("(description LIKE ? OR details LIKE ?)")
        parameters.extend([f"%{search}%", f"%{search}%"])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(get_connection()) as connection:
        rows = connection.execute(
            f"""
            SELECT * FROM events
            {where}
            ORDER BY id DESC
            LIMIT ?
            """,
            (*parameters, limit),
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


def get_event_count():
    with closing(get_connection()) as connection:
        return connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
