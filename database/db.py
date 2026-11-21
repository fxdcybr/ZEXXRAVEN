
import os
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "database" / "zexxraven.db"
DATABASE_PATH = Path(os.getenv("ZEXXRAVEN_DB_PATH", DEFAULT_DATABASE_PATH))
SCHEMA_PATH = PROJECT_ROOT / "database" / "schema.sql"

def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection

def initialize_database():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_connection() as connection:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as schema_file:
            schema = schema_file.read()
        connection.executescript(schema)
    print("[+] Database initialized successfully.")
