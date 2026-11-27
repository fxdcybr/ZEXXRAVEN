import os
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "database" / "zexxraven.db"
DATABASE_PATH = Path(os.getenv("ZEXXRAVEN_DB_PATH", DEFAULT_DATABASE_PATH))
SCHEMA_PATH = PROJECT_ROOT / "database" / "schema.sql"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _ensure_columns(connection, table, columns):
    existing = {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }
    for column_name, definition in columns.items():
        if column_name not in existing:
            connection.execute(
                f"ALTER TABLE {table} ADD COLUMN {column_name} {definition}"
            )


def initialize_database():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_connection() as connection:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as schema_file:
            connection.executescript(schema_file.read())
        _ensure_columns(connection, "alerts", {
            "rule_id": "TEXT",
            "category": "TEXT",
            "acknowledged_at": "TEXT",
            "resolved_at": "TEXT",
        })
        _ensure_columns(connection, "events", {
            "alert_id": "INTEGER",
            "rule_id": "TEXT",
            "category": "TEXT",
        })
        connection.executescript("""
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
            CREATE INDEX IF NOT EXISTS idx_events_alert_id ON events(alert_id);
        """)
    print("[+] Database initialized successfully.")
