import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.file_monitor import FileMonitorHandler
from database.db import get_connection

def test_file_lifecycle():
    test_directory = Path("tests/fim_lifecycle")
    test_directory.mkdir(exist_ok=True)

    test_file = test_directory / "lifecycle_test.txt"
    filepath = str(test_file)

    handler = FileMonitorHandler()

    # Simulate file creation
    test_file.write_text("Created file", encoding="utf-8")

    class MockEvent:
        src_path = filepath
        is_directory = False

    handler.on_created(MockEvent())

    # Verify creation event
    with get_connection() as connection:
        created_event = connection.execute(
            "SELECT * FROM events WHERE event_type = 'Created' AND description = ?",
            (f"File created: {filepath}",)
        ).fetchone()

        monitored_file = connection.execute(
            "SELECT * FROM monitored_files WHERE filepath = ?",
            (filepath,)
        ).fetchone()

    assert created_event is not None
    assert monitored_file is not None

    print("[+] Creation event persisted")

    # Simulate file deletion
    test_file.unlink()
    handler.on_deleted(MockEvent())

    # Verify deletion event and status
    with get_connection() as connection:
        deleted_event = connection.execute(
            "SELECT * FROM events WHERE event_type = 'Deleted' AND description = ?",
            (f"File deleted: {filepath}",)
        ).fetchone()

        monitored_file = connection.execute(
            "SELECT * FROM monitored_files WHERE filepath = ?",
            (filepath,)
        ).fetchone()

    assert deleted_event is not None
    assert monitored_file is not None
    assert monitored_file["status"] == "Deleted"

    print("[-] Deletion event persisted")
    print("[+] File status updated to Deleted")
    print("\n[+] Lifecycle integration test passed!")

    # Cleanup
    with get_connection() as connection:
        with connection:
            connection.execute(
                "DELETE FROM events WHERE description LIKE ?",
                (f"%{filepath}%",)
            )
            connection.execute(
                "DELETE FROM monitored_files WHERE filepath = ?",
                (filepath,)
            )

if __name__ == "__main__":
    test_file_lifecycle()