from database.db import initialize_database, get_connection
from database.file_db import update_monitored_file, get_all_monitored_files

def test_get_all_monitored_files():
    initialize_database()
    paths = ["tests/example1.txt", "tests/example2.txt"]
    try:
        for filepath in paths:
            update_monitored_file(filepath, f"test_hash_{filepath}")
        files = get_all_monitored_files()
        assert isinstance(files, list)
        assert all(any(file["filepath"] == filepath for file in files) for filepath in paths)
    finally:
        with get_connection() as connection:
            with connection:
                connection.executemany(
                    "DELETE FROM monitored_files WHERE filepath = ?",
                    [(filepath,) for filepath in paths]
                )
