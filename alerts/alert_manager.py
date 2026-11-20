import json
from datetime import datetime
from contextlib import closing
from database.db import get_connection


def save_alert(finding):
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")

    title = finding.get("title", "Untitled Alert")
    severity = finding.get("severity", "Info")

    source = finding.get("source")

    if not source:
        source = (
            f"{finding.get('process_name', 'Unknown process')} "
            f"(PID: {finding.get('pid', 'Unknown')})"
        )

    # Check for an existing unresolved alert
    with closing(get_connection()) as connection:
        existing = connection.execute(
            """
            SELECT id
            FROM alerts
            WHERE title = ?
              AND source = ?
              AND severity = ?
              AND status IN ('New', 'Investigating')
            ORDER BY id DESC
            LIMIT 1
            """,
            (title, source, severity)
        ).fetchone()

        if existing:
            return {
                "alert_id": existing["id"],
                "duplicate": True
            }

    evidence = json.dumps(
        finding.get("evidence", {}),
        indent=2
    )

    description = (
        f"{finding.get('description', '')}\n\n"
        f"Evidence: {evidence}"
    )

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.execute(
                """
                INSERT INTO alerts (
                    timestamp,
                    title,
                    description,
                    severity,
                    source,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    title,
                    description,
                    severity,
                    source,
                    "New"
                )
            )

            return {
                "alert_id": cursor.lastrowid,
                "duplicate": False
            }


def get_alerts():
    with closing(get_connection()) as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM alerts
            ORDER BY id DESC
            """
        ).fetchall()

        return [dict(row) for row in rows]


def update_alert_status(alert_id, new_status):
    allowed_statuses = {"New", "Investigating", "Resolved"}

    if new_status not in allowed_statuses:
        raise ValueError(f"Invalid status: {new_status}")

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.execute(
                """
                UPDATE alerts
                SET status = ?
                WHERE id = ?
                """,
                (new_status, alert_id)
            )

            return cursor.rowcount > 0