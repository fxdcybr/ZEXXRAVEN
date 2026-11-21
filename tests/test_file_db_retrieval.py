from database.db import initialize_database, get_connection
from database.file_db import update_monitored_file, get_monitored_file

def test_file_db_retrieval():
    initialize_database()
    test_path = "tests/retrieval_test.txt"
    test_hash = "abc123testhash"
    missing_path = "tests/nonexistent_file.txt"
    try:
        update_monitored_file(test_path, test_hash)
        result = get_monitored_file(test_path)
        assert result is not None
        assert result["filepath"] == test_path
        assert result["hash_value"] == test_hash
        assert result["status"] == "Monitored"
        assert get_monitored_file(missing_path) is None
    finally:
        with get_connection() as connection:
            with connection:
                connection.execute(
                    "DELETE FROM monitored_files WHERE filepath = ?",
                    (test_path,)
                )
