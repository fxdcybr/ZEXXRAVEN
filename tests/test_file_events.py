from pathlib import Path
from database.db import get_connection
from monitoring.files.file_monitor import FileMonitorHandler

def test_file_creation_and_deletion():
    test_directory = Path("tests/fim_events")
    test_file = test_directory / "event_test.txt"
    filepath = str(test_file)
    test_directory.mkdir(parents=True, exist_ok=True)
    handler = FileMonitorHandler()

    class MockEvent:
        src_path = filepath
        is_directory = False

    try:
        test_file.write_text("Test file", encoding="utf-8")
        handler.on_created(MockEvent())
        assert filepath in handler.file_hashes

        test_file.unlink()
        handler.on_deleted(MockEvent())
        assert filepath not in handler.file_hashes
    finally:
        test_file.unlink(missing_ok=True)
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
        if test_directory.exists():
            test_directory.rmdir()
