import tempfile
from pathlib import Path
from monitoring.files.file_monitor import FileMonitorHandler

def test_file_integrity_monitor():
    with tempfile.TemporaryDirectory(dir="tests", prefix="fim_test_") as temp_directory:
        test_directory = Path(temp_directory)
        test_file = test_directory / "integrity_test.txt"
        filepath = str(test_file)

        test_file.write_text("Original content", encoding="utf-8")

        handler = FileMonitorHandler()
        handler.establish_baseline(test_directory)

        original_hash = handler.file_hashes[filepath]

        test_file.write_text("Modified content", encoding="utf-8")

        class MockEvent:
            src_path = filepath
            is_directory = False

        handler.on_modified(MockEvent())

        updated_hash = handler.file_hashes[filepath]

        assert original_hash != updated_hash
        assert updated_hash is not None