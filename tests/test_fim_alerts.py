import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.files.file_monitor import FileMonitorHandler
from database.db import get_connection


def test_fim_alerts():
    test_directory = Path("tests/fim_alerts")
    test_directory.mkdir(exist_ok=True)

    test_file = test_directory / f"alert_test_{uuid.uuid4().hex[:8]}.txt"
    filepath = str(test_file)

    test_file.write_text("Original content", encoding="utf-8")

    handler = FileMonitorHandler()
    handler.establish_baseline(test_directory)

    class MockEvent:
        src_path = filepath
        is_directory = False

    # First modification
    test_file.write_text("Modified content", encoding="utf-8")
    handler.on_modified(MockEvent())

    # Verify modification alert
    with get_connection() as connection:
        modification_alert = connection.execute(
            """
            SELECT * FROM alerts
            WHERE title = 'File Integrity Change Detected'
              AND source = ?
            """,
            (f"File Integrity Monitoring: {filepath}",)
        ).fetchone()

    assert modification_alert is not None
    print("[+] Modification alert created")

    # Second modification - should be deduplicated
    test_file.write_text("Modified content again", encoding="utf-8")
    handler.on_modified(MockEvent())

    with get_connection() as connection:
        modification_alerts = connection.execute(
            """
            SELECT COUNT(*) FROM alerts
            WHERE title = 'File Integrity Change Detected'
              AND source = ?
              AND status IN ('New', 'Investigating')
            """,
            (f"File Integrity Monitoring: {filepath}",)
        ).fetchone()[0]

    assert modification_alerts == 1
    print("[+] Duplicate modification alert suppressed")

    # File deletion
    test_file.unlink()
    handler.on_deleted(MockEvent())

    with get_connection() as connection:
        deletion_alert = connection.execute(
            """
            SELECT * FROM alerts
            WHERE title = 'Monitored File Deleted'
              AND source = ?
            """,
            (f"File Integrity Monitoring: {filepath}",)
        ).fetchone()

    assert deletion_alert is not None
    print("[+] Deletion alert created")

    print("\n[+] FIM alert integration test passed!")

    # Cleanup test database records
    with get_connection() as connection:
        with connection:
            connection.execute(
                "DELETE FROM alerts WHERE source = ?",
                (f"File Integrity Monitoring: {filepath}",)
            )
            connection.execute(
                "DELETE FROM events WHERE description LIKE ?",
                (f"%{filepath}%",)
            )
            connection.execute(
                "DELETE FROM monitored_files WHERE filepath = ?",
                (filepath,)
            )


if __name__ == "__main__":
    test_fim_alerts()