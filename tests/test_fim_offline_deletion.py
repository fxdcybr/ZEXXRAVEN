import tempfile
from pathlib import Path
from database.db import initialize_database, get_connection
from database.file_db import update_monitored_file, get_monitored_file
from monitoring.files.hashing import calculate_file_hash
from monitoring.files.file_monitor import FileMonitorHandler

def test_offline_deletion_detection():
    initialize_database()

    with tempfile.TemporaryDirectory(dir="tests", prefix="fim_offline_deletion_") as temp_directory:
        test_directory = Path(temp_directory)
        test_file = test_directory / "deleted_file.txt"
        filepath = str(test_file)

        try:
            test_file.write_text(
                "This file should be detected as deleted",
                encoding="utf-8"
            )

            original_hash = calculate_file_hash(test_file)
            update_monitored_file(filepath, original_hash)

            test_file.unlink()

            handler = FileMonitorHandler()
            handler.establish_baseline(test_directory)

            record = get_monitored_file(filepath)

            assert record is not None
            assert record["status"] == "Deleted"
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
