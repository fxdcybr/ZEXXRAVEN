import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.file_monitor import FileMonitorHandler

def test_file_integrity_monitor():
    test_directory = Path("tests/fim_test")
    test_directory.mkdir(exist_ok=True)

    test_file = test_directory / "integrity_test.txt"
    test_file.write_text("Original content", encoding="utf-8")

    handler = FileMonitorHandler()
    handler.establish_baseline(test_directory)

    original_hash = handler.file_hashes[str(test_file)]

    print("\nOriginal hash:", original_hash)

    test_file.write_text("Modified content", encoding="utf-8")

    class MockEvent:
        src_path = str(test_file)
        is_directory = False

    handler.on_modified(MockEvent())

    updated_hash = handler.file_hashes[str(test_file)]

    print("\nUpdated hash:", updated_hash)

    assert original_hash != updated_hash
    assert updated_hash is not None

    print("\nFile integrity test passed!")

if __name__ == "__main__":
    test_file_integrity_monitor()