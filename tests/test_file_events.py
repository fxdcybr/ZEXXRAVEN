import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.file_monitor import FileMonitorHandler

def test_file_creation_and_deletion():
    test_directory = Path("tests/fim_events")
    test_directory.mkdir(exist_ok=True)

    test_file = test_directory / "event_test.txt"

    handler = FileMonitorHandler()

    test_file.write_text("Test file", encoding="utf-8")

    class MockEvent:
        src_path = str(test_file)
        is_directory = False

    handler.on_created(MockEvent())

    assert str(test_file) in handler.file_hashes
    print("[+] File creation detection passed")

    test_file.unlink()

    handler.on_deleted(MockEvent())

    assert str(test_file) not in handler.file_hashes
    print("[-] File deletion detection passed")

    print("\nFile event tests passed!")

if __name__ == "__main__":
    test_file_creation_and_deletion()