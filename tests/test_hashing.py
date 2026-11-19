import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.hashing import calculate_file_hash


def test_hashing():
    test_file = Path("tests/hash_test.txt")
    test_file.write_text("ZEXXRAVEN file integrity test", encoding="utf-8")

    file_hash = calculate_file_hash(test_file)

    print("File:", test_file)
    print("SHA-256:", file_hash)

    assert file_hash is not None
    assert len(file_hash) == 64

    print("\nHashing test passed!")


if __name__ == "__main__":
    test_hashing()
    