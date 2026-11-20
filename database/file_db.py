import json
from datetime import datetime, timezone
from contextlib import closing
from database.db import get_connection

def record_file_event(event_type, filepath, severity="Info", details=None):
    timestamp = datetime.now(timezone.utc).isoformat()
    description = f"File {event_type.lower()}: {filepath}"
    with closing(get_connection()) as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO events (
                    timestamp, event_type, severity,
                    source, description, details
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    event_type,
                    severity,
                    "File Integrity Monitoring",
                    description,
                    json.dumps(details or {})
                )
            )

def update_monitored_file(filepath, hash_value, status="Monitored"):
    timestamp = datetime.now(timezone.utc).isoformat()
    with closing(get_connection()) as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO monitored_files (
                    filepath, hash_value, last_modified, status
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(filepath) DO UPDATE SET
                    hash_value = excluded.hash_value,
                    last_modified = excluded.last_modified,
                    status = excluded.status
                """,
                (filepath, hash_value, timestamp, status)
            )

def get_monitored_file(filepath):
    with closing(get_connection()) as connection:
        row = connection.execute(
            """
            SELECT *
            FROM monitored_files
            WHERE filepath = ?
            """,
            (filepath,)
        ).fetchone()
        return dict(row) if row else None

def get_all_monitored_files():
    with closing(get_connection()) as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM monitored_files
            WHERE status = 'Monitored'
            """
        ).fetchall()
        return [dict(row) for row in rows]