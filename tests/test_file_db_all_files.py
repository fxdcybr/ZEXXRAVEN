from database.db import initialize_database
from database.file_db import update_monitored_file, get_all_monitored_files

initialize_database()

update_monitored_file("tests/example1.txt", "hash1")
update_monitored_file("tests/example2.txt", "hash2")

files = get_all_monitored_files()

assert isinstance(files, list)
assert any(file["filepath"] == "tests/example1.txt" for file in files)
assert any(file["filepath"] == "tests/example2.txt" for file in files)

print("All monitored files retrieval test passed!")
print(f"Retrieved {len(files)} monitored files")