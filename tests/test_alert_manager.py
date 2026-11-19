import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from alerts.alert_manager import save_alert, get_alerts


def test_alert_storage():
    test_finding = {
        "rule_id": "TEST-001",
        "severity": "High",
        "title": "Test Alert",
        "description": "This is a test alert.",
        "pid": 1234,
        "process_name": "test_process",
        "evidence": {
            "cpu_percent": 95.5
        }
    }

    alert_id = save_alert(test_finding)

    print("Saved alert ID:", alert_id)

    alerts = get_alerts()

    print("Total alerts stored:", len(alerts))
    print("\nLatest alert:")
    print(alerts[0])


if __name__ == "__main__":
    test_alert_storage()
        