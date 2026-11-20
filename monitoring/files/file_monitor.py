from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from monitoring.files.hashing import calculate_file_hash
from database.file_db import record_file_event, update_monitored_file
from alerts.alert_manager import save_alert
from pathlib import Path
from config import EXCLUDED_DIRECTORIES, FILE_MONITOR_RECURSIVE
import time


class FileMonitorHandler(FileSystemEventHandler):
    def __init__(self):
        self.file_hashes = {}

    def is_excluded(self, filepath):
        path = Path(filepath)
        return any(part in EXCLUDED_DIRECTORIES for part in path.parts)

    def establish_baseline(self, directory):
        directory = Path(directory)

        for file_path in directory.rglob("*"):
            if file_path.is_file() and not self.is_excluded(file_path):
                file_hash = calculate_file_hash(file_path)

                if file_hash:
                    filepath = str(file_path)
                    self.file_hashes[filepath] = file_hash
                    update_monitored_file(filepath, file_hash)

        print(f"[*] Baseline established for {len(self.file_hashes)} files")

    def on_created(self, event):
        if event.is_directory or self.is_excluded(event.src_path):
            return

        file_hash = calculate_file_hash(event.src_path)

        if file_hash:
            self.file_hashes[event.src_path] = file_hash
            update_monitored_file(event.src_path, file_hash)

        record_file_event(
            "Created",
            event.src_path,
            details={"hash": file_hash}
        )

        print(f"[+] File created: {event.src_path}")

    def on_modified(self, event):
        if event.is_directory or self.is_excluded(event.src_path):
            return

        new_hash = calculate_file_hash(event.src_path)

        if not new_hash:
            return

        old_hash = self.file_hashes.get(event.src_path)

        if old_hash is None:
            self.file_hashes[event.src_path] = new_hash
            update_monitored_file(event.src_path, new_hash)
            return

        if old_hash != new_hash:
            record_file_event(
                "Modified",
                event.src_path,
                severity="Medium",
                details={
                    "previous_hash": old_hash,
                    "current_hash": new_hash
                }
            )

            finding = {
                "title": "File Integrity Change Detected",
                "severity": "Medium",
                "source": f"File Integrity Monitoring: {event.src_path}",
                "description": (
                    "A monitored file has been modified. "
                    "Its SHA-256 hash no longer matches the previous baseline."
                ),
                "evidence": {
                    "filepath": event.src_path,
                    "previous_hash": old_hash,
                    "current_hash": new_hash
                }
            }

            alert_result = save_alert(finding)

            print(f"[!] INTEGRITY CHANGE DETECTED: {event.src_path}")
            print(f"    Previous hash: {old_hash}")
            print(f"    Current hash:  {new_hash}")
            print(f"    Alert ID: {alert_result['alert_id']}")

            if alert_result["duplicate"]:
                print("    Existing alert reused (duplicate suppressed)")

            self.file_hashes[event.src_path] = new_hash
            update_monitored_file(event.src_path, new_hash)

    def on_deleted(self, event):
        if event.is_directory or self.is_excluded(event.src_path):
            return

        old_hash = self.file_hashes.pop(event.src_path, None)

        record_file_event(
            "Deleted",
            event.src_path,
            severity="Medium",
            details={"previous_hash": old_hash}
        )

        if old_hash:
            update_monitored_file(
                event.src_path,
                old_hash,
                status="Deleted"
            )

            finding = {
                "title": "Monitored File Deleted",
                "severity": "Medium",
                "source": f"File Integrity Monitoring: {event.src_path}",
                "description": (
                    "A monitored file has been deleted from the filesystem."
                ),
                "evidence": {
                    "filepath": event.src_path,
                    "previous_hash": old_hash
                }
            }

            alert_result = save_alert(finding)

            print(f"[-] File deleted: {event.src_path}")
            print(f"    Alert ID: {alert_result['alert_id']}")

            if alert_result["duplicate"]:
                print("    Existing alert reused (duplicate suppressed)")
        else:
            print(f"[-] File deleted: {event.src_path}")


def start_file_monitor(directory):
    handler = FileMonitorHandler()
    handler.establish_baseline(directory)

    observer = Observer()
    observer.schedule(
        handler,
        directory,
        recursive=FILE_MONITOR_RECURSIVE
    )
    observer.start()

    print(f"[*] Monitoring directory: {directory}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()