import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.file_monitor import FileMonitorHandler


def test_fim_exclusions():
    test_directory = Path("tests/fim_exclusions")
    excluded_directory = test_directory / ".venv"
    normal_directory = test_directory / "normal"

    excluded_directory.mkdir(parents=True, exist_ok=True)
    normal_directory.mkdir(parents=True, exist_ok=True)

    excluded_file = excluded_directory / "excluded.txt"
    normal_file = normal_directory / "normal.txt"

    excluded_file.write_text("Excluded file", encoding="utf-8")
    normal_file.write_text("Normal file", encoding="utf-8")

    handler = FileMonitorHandler()
    handler.establish_baseline(test_directory)

    assert str(excluded_file) not in handler.file_hashes
    assert str(normal_file) in handler.file_hashes

    print("[+] Excluded directory ignored")
    print("[+] Normal directory monitored")
    print("[+] FIM exclusion test passed!")


if __name__ == "__main__":
    test_fim_exclusions()