import tempfile
from pathlib import Path
from monitoring.files.file_monitor import FileMonitorHandler
from database.db import get_connection

def test_fim_integration():
    with tempfile.TemporaryDirectory(dir="tests", prefix="fim_integration_") as temp_directory:
        test_directory = Path(temp_directory)
        test_file = test_directory / "integration_test.txt"
        filepath = str(test_file)

        test_file.write_text("Original content", encoding="utf-8")

        handler = FileMonitorHandler()
        handler.establish_baseline(test_directory)

        original_hash = handler.file_hashes[filepath]

        test_file.write_text("Modified content", encoding="utf-8")

        class MockEvent:
            src_path = filepath
            is_directory = False

        try:
            handler.on_modified(MockEvent())

            updated_hash = handler.file_hashes[filepath]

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