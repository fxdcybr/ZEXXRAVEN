import os
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from monitoring.files.hashing import calculate_file_hash
from database.file_db import (
    record_file_event,
    update_monitored_file,
    get_monitored_file,
    get_all_monitored_files
)
from detection.engine import process_findings
from config import EXCLUDED_DIRECTORIES, FILE_MONITOR_RECURSIVE


class FileMonitorHandler(FileSystemEventHandler):
    def __init__(self):
        self.file_hashes = {}

    def is_excluded(self, filepath):
        path = Path(filepath)
        return any(part in EXCLUDED_DIRECTORIES for part in path.parts)

    def normalize_path(self, filepath):
        return os.path.normcase(str(Path(filepath).resolve()))

    def is_inside_directory(self, filepath, directory):
        try:
            return os.path.commonpath(
                [self.normalize_path(filepath), self.normalize_path(directory)]
            ) == self.normalize_path(directory)
        except ValueError:
            return False

    def establish_baseline(self, directory):
        directory = Path(directory)
        baseline_count = 0
        current_files = set()

        # Scan currently existing files
        for file_path in directory.rglob("*"):
            if not file_path.is_file() or self.is_excluded(file_path):
                continue

            file_hash = calculate_file_hash(file_path)

            if not file_hash:
                continue

            filepath = str(file_path)
            normalized_path = self.normalize_path(filepath)
            current_files.add(normalized_path)

            existing_record = get_monitored_file(filepath)

            # Detect modifications that happened while offline
            if existing_record and existing_record["status"] == "Monitored":
                previous_hash = existing_record["hash_value"]

                if previous_hash != file_hash:
                    record_file_event(
                        "Modified While Offline",
                        filepath,
                        severity="Medium",
                        details={
                            "previous_hash": previous_hash,
                            "current_hash": file_hash
                        }
                    )

                    finding = {
                        "title": "File Integrity Change Detected While Offline",
                        "severity": "Medium",
                        "source": f"File Integrity Monitoring: {filepath}",
                        "description": (
                            "A monitored file changed while ZEXXRAVEN "
                            "was not running. Its SHA-256 hash differs "
                            "from the previously stored baseline."
                        ),
                        "evidence": {
                            "filepath": filepath,
                            "previous_hash": previous_hash,
                            "current_hash": file_hash
                        }
                    }

                    alert_result = process_findings([finding])["alerts"][0]

                    print(f"[!] OFFLINE INTEGRITY CHANGE DETECTED: {filepath}")
                    print(f"    Previous hash: {previous_hash}")
                    print(f"    Current hash:  {file_hash}")
                    print(f"    Alert ID: {alert_result['alert_id']}")

                    if alert_result["duplicate"]:
                        print("    Existing alert reused (duplicate suppressed)")

            # Store current state as the new baseline
            self.file_hashes[filepath] = file_hash
            update_monitored_file(filepath, file_hash)
            baseline_count += 1

        # Detect files deleted while ZEXXRAVEN was offline
        previous_files = get_all_monitored_files()

        for record in previous_files:
            filepath = record["filepath"]

            if not self.is_inside_directory(filepath, directory):
                continue

            if self.is_excluded(filepath):
                continue

            normalized_path = self.normalize_path(filepath)

            if normalized_path not in current_files:
                previous_hash = record["hash_value"]

                record_file_event(
                    "Deleted While Offline",
                    filepath,
                    severity="Medium",
                    details={"previous_hash": previous_hash}
                )

                finding = {
                    "title": "Monitored File Deleted While Offline",
                    "severity": "Medium",
                    "source": f"File Integrity Monitoring: {filepath}",
                    "description": (
                        "A monitored file was deleted while ZEXXRAVEN "
                        "was not running."
                    ),
                    "evidence": {
                        "filepath": filepath,
                        "previous_hash": previous_hash
                    }
                }

                alert_result = process_findings([finding])["alerts"][0]

                # Mark as deleted to prevent repeat detection
                update_monitored_file(
                    filepath,
                    previous_hash,
                    status="Deleted"
                )

                print(f"[-] OFFLINE FILE DELETION DETECTED: {filepath}")
                print(f"    Alert ID: {alert_result['alert_id']}")

                if alert_result["duplicate"]:
                    print("    Existing alert reused (duplicate suppressed)")

        print(f"[*] Baseline established for {baseline_count} files")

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

            alert_result = process_findings([finding])["alerts"][0]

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

            alert_result = process_findings([finding])["alerts"][0]

            print(f"[-] File deleted: {event.src_path}")
            print(f"    Alert ID: {alert_result['alert_id']}")

            if alert_result["duplicate"]:
                print("    Existing alert reused (duplicate suppressed)")
        else:
            print(f"[-] File deleted: {event.src_path}")


    def on_moved(self, event):
        """Track files saved through atomic temp-file rename operations."""
        if event.is_directory or self.is_excluded(event.dest_path):
            return

        destination = event.dest_path
        file_hash = calculate_file_hash(destination)
        if not file_hash:
            return

        self.file_hashes[destination] = file_hash
        update_monitored_file(destination, file_hash)
        record_file_event(
            "Created",
            destination,
            details={
                "hash": file_hash,
                "origin": "filesystem_move",
                "source_path": event.src_path
            }
        )
        print(f"[+] File created through move: {destination}")



def start_file_monitor(directory):
    """Start one non-blocking watchdog observer for a monitored directory."""
    directory = Path(directory).expanduser()

    if not directory.is_dir():
        print(f"[!] FIM directory unavailable; skipping: {directory}")
        return None

    handler = FileMonitorHandler()
    handler.establish_baseline(directory)

    observer = Observer()
    observer.schedule(
        handler,
        str(directory),
        recursive=FILE_MONITOR_RECURSIVE
    )
    observer.start()

    print(f"[*] Monitoring directory: {directory}")
    return observer


def start_file_monitors(directories):
    """Start observers for all configured directories and return them."""
    observers = []

    for directory in directories:
        try:
            observer = start_file_monitor(directory)
            if observer is not None:
                observers.append(observer)
        except Exception as error:
            print(f"[!] Unable to start FIM for {directory}: {error}")

    return observers


def stop_file_monitors(observers):
    """Stop and join all observers started by start_file_monitors()."""
    for observer in observers:
        observer.stop()

    for observer in observers:
        observer.join()

    if observers:
        print("[*] File Integrity Monitoring stopped.")
