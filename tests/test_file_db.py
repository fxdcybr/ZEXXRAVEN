import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.file_db import record_file_event, update_monitored_file
from database.db import get_connection

def test_file_database():
    filepath = "tests/database_fim_test.txt"
    test_hash = "a" * 64

    record_file_event(
        "Created",
        filepath,
        details={"test": True}
    )

    update_monitored_file(filepath, test_hash)

    with get_connection() as connection:
        event = connection.execute(
            "SELECT * FROM events WHERE description = ?",
            (f"File created: {filepath}",)
        ).fetchone()

        monitored_file = connection.execute(
            "SELECT * FROM monitored_files WHERE filepath = ?",
            (filepath,)
        ).fetchone()

    assert event is not None
    assert monitored_file is not None
    assert monitored_file["hash_value"] == test_hash

    print("[+] File event successfully stored")
    print("[+] File hash successfully stored")
    print("[+] Database integration test passed!")

    # Clean up test records
    with get_connection() as connection:
        with connection:
            connection.execute(
                "DELETE FROM events WHERE description = ?",
                (f"File created: {filepath}",)
            )
            connection.execute(
                "DELETE FROM monitored_files WHERE filepath = ?",
                (filepath,)
            )

if __name__ == "__main__":
    test_file_database()