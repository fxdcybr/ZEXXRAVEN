from database.db import initialize_database
from database.file_db import update_monitored_file, get_monitored_file

initialize_database()

test_path = "tests/retrieval_test.txt"
test_hash = "abc123testhash"

update_monitored_file(test_path, test_hash)

result = get_monitored_file(test_path)

assert result is not None
assert result["filepath"] == test_path
assert result["hash_value"] == test_hash
assert result["status"] == "Monitored"

missing = get_monitored_file("tests/nonexistent_file.txt")
assert missing is None

print("File DB retrieval tests passed!")