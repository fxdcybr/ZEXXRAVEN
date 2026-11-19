import sys
from pathlib import Path
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from alerts.alert_manager import save_alert


def test_alert_deduplication():
    unique_title = f"Deduplication Test {uuid.uuid4()}"

    finding = {
        "severity": "Medium",
        "title": unique_title,
        "description": "Testing duplicate alert suppression.",
        "pid": 9999,
        "process_name": "dedup_test_process",
        "evidence": {
            "test": True
        }
    }

    first_result = save_alert(finding)
    second_result = save_alert(finding)

    print("First submission:", first_result)
    print("Second submission:", second_result)

    assert first_result["duplicate"] is False
    assert second_result["duplicate"] is True
    assert first_result["alert_id"] == second_result["alert_id"]

    print("\nDeduplication test passed!")


if __name__ == "__main__":
    test_alert_deduplication()