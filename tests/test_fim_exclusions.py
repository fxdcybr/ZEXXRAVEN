import tempfile
from pathlib import Path
from monitoring.files.file_monitor import FileMonitorHandler

def test_fim_exclusions():
    with tempfile.TemporaryDirectory(dir="tests", prefix="fim_exclusions_") as temp_directory:
        test_directory = Path(temp_directory)
        excluded_directory = test_directory / ".venv"
        normal_directory = test_directory / "normal"

        excluded_directory.mkdir()
        normal_directory.mkdir()

        excluded_file = excluded_directory / "excluded.txt"
        normal_file = normal_directory / "normal.txt"

        excluded_file.write_text("Excluded file", encoding="utf-8")
        normal_file.write_text("Normal file", encoding="utf-8")

        handler = FileMonitorHandler()
        handler.establish_baseline(test_directory)

        assert str(excluded_file) not in handler.file_hashes
        assert str(normal_file) in handler.file_hashes