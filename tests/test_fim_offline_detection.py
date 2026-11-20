from pathlib import Path
from database.db import initialize_database
from database.file_db import update_monitored_file
from monitoring.files.hashing import calculate_file_hash
from monitoring.files.file_monitor import FileMonitorHandler

initialize_database()

test_directory = Path("tests/fim_offline_test")
test_directory.mkdir(exist_ok=True)

test_file = test_directory / "important.txt"
test_file.write_text("Original content")

handler = FileMonitorHandler()

# Simulate the original baseline
original_hash = calculate_file_hash(test_file)
update_monitored_file(str(test_file), original_hash)

print("[+] Original baseline stored")

# Simulate the file changing while ZEXXRAVEN is offline
test_file.write_text("Modified while ZEXXRAVEN was offline")

print("[+] File modified while monitoring was stopped")

# Simulate ZEXXRAVEN restarting
handler.establish_baseline(test_directory)

# Verify the new hash is stored
new_hash = calculate_file_hash(test_file)

assert new_hash != original_hash

print("[+] Offline modification test completed")
print("[+] Original hash:", original_hash)
print("[+] New hash:", new_hash)