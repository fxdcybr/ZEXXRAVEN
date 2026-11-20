import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.file_monitor import FileMonitorHandler
from database.db import get_connection

def test_fim_integration():
    test_directory = Path("tests/fim_integration")
    test_directory.mkdir(exist_ok=True)

    test_file = test_directory / "integration_test.txt"
    filepath = str(test_file)

    test_file.write_text("Original content", encoding="utf-8")

    # Clean previous test records
    with get_connection() as connection:
        with connection:
            connection.execute(
                "DELETE FROM events WHERE source = 'File Integrity Monitoring' AND description LIKE ?",
                (f"%{filepath}%",)
            )
            connection.execute(
                "DELETE FROM monitored_files WHERE filepath = ?",
                (filepath,)
            )

    handler = FileMonitorHandler()

    # Establish baseline
    handler.establish_baseline(test_directory)

    original_hash = handler.file_hashes[filepath]

    # Modify file
    test_file.write_text("Modified content", encoding="utf-8")

    class MockEvent:
        src_path = filepath
        is_directory = False

    handler.on_modified(MockEvent())

    updated_hash = handler.file_hashes[filepath]

    # Verify database records
    with get_connection() as connection:
        event = connection.execute(
            "SELECT * FROM events WHERE event_type = 'Modified' AND description = ?",
            (f"File modified: {filepath}",)
        ).fetchone()

        monitored_file = connection.execute(
            "SELECT * FROM monitored_files WHERE filepath = ?",
            (filepath,)
        ).fetchone()

    assert original_hash != updated_hash
    assert event is not None
    assert monitored_file is not None
    assert monitored_file["hash_value"] == updated_hash

    print("\n[+] File modification detected")
    print("[+] Event persisted in SQLite")
    print("[+] Updated hash persisted in SQLite")
    print("[+] FIM integration test passed!")

    # Cleanup
    with get_connection() as connection:
        with connection:
            connection.execute(
                "DELETE FROM events WHERE description = ?",
                (f"File modified: {filepath}",)
            )
            connection.execute(
                "DELETE FROM monitored_files WHERE filepath = ?",
                (filepath,)
            )

    test_file.unlink(missing_ok=True)

if __name__ == "__main__":
    test_fim_integration()