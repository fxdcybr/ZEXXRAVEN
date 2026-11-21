import tempfile
from pathlib import Path
from monitoring.files.file_monitor import FileMonitorHandler
from database.db import get_connection

def test_file_lifecycle():
    with tempfile.TemporaryDirectory(dir="tests", prefix="fim_lifecycle_") as temp_directory:
        test_directory = Path(temp_directory)
        test_file = test_directory / "lifecycle_test.txt"
        filepath = str(test_file)

        handler = FileMonitorHandler()

        class MockEvent:
            src_path = filepath
            is_directory = False

        try:
            # Simulate file creation
            test_file.write_text("Created file", encoding="utf-8")
            handler.on_created(MockEvent())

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

            # Simulate file deletion
            test_file.unlink()
            handler.on_deleted(MockEvent())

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

        finally:
            with get_connection() as connection:
                with connection:
                    connection.execute(
                        "DELETE FROM events WHERE description LIKE ?",
                        (f"%{filepath}%",)
                    )
                    connection.execute(
                        "DELETE FROM alerts WHERE source LIKE ?",
                        (f"%{filepath}%",)
                    )
                    connection.execute(
                        "DELETE FROM monitored_files WHERE filepath = ?",
                        (filepath,)
                    )