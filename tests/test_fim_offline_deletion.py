from pathlib import Path
from database.db import initialize_database
from database.file_db import update_monitored_file, get_monitored_file
from monitoring.files.hashing import calculate_file_hash
from monitoring.files.file_monitor import FileMonitorHandler

initialize_database()

test_directory = Path("tests/fim_offline_deletion_test")
test_directory.mkdir(parents=True, exist_ok=True)

test_file = test_directory / "deleted_file.txt"
test_file.write_text("This file should be detected as deleted")

# Store its original baseline
original_hash = calculate_file_hash(test_file)
update_monitored_file(str(test_file), original_hash)

print("[+] Original file baseline stored")

# Simulate shutdown: delete the file while monitoring is offline
test_file.unlink()

print("[+] File deleted while ZEXXRAVEN was offline")

# Simulate startup
handler = FileMonitorHandler()
handler.establish_baseline(test_directory)

# Verify the database status
record = get_monitored_file(str(test_file))

assert record is not None
assert record["status"] == "Deleted"

print("[+] Offline deletion successfully detected")
print("[+] Database status:", record["status"])
print("[+] Offline deletion test passed!")