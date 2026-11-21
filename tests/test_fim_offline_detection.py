import tempfile
from pathlib import Path
from database.db import initialize_database, get_connection
from database.file_db import update_monitored_file, get_monitored_file
from monitoring.files.hashing import calculate_file_hash
from monitoring.files.file_monitor import FileMonitorHandler

def test_offline_modification_detection():
    initialize_database()

    with tempfile.TemporaryDirectory(dir="tests", prefix="fim_offline_") as temp_directory:
        test_directory = Path(temp_directory)
        test_file = test_directory / "important.txt"
        filepath = str(test_file)

        try:
            test_file.write_text("Original content", encoding="utf-8")
            original_hash = calculate_file_hash(test_file)
            update_monitored_file(filepath, original_hash)

            test_file.write_text(
                "Modified while ZEXXRAVEN was offline",
                encoding="utf-8"
            )

            handler = FileMonitorHandler()
            handler.establish_baseline(test_directory)

            new_hash = calculate_file_hash(test_file)
            record = get_monitored_file(filepath)

            assert new_hash != original_hash
            assert record is not None
            assert record["hash_value"] == new_hash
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
