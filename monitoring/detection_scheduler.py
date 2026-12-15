"""Background collection and detection loop for ZEXXRAVEN.

The dashboard and manual scan endpoints are presentation/on-demand interfaces;
this worker continuously feeds process, socket and packet telemetry to the
existing detection engine so alert generation does not depend on HTTP requests.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone

from detection.engine import run_detection
from monitoring.network.connection_monitor import get_network_connections
from monitoring.network.packet_monitor import drain_port_scan_findings
from monitoring.processes.process_monitor import get_running_processes

logger = logging.getLogger("zexxraven.detection.scheduler")
_INTERVAL = max(2, int(os.getenv("ZEXXRAVEN_DETECTION_INTERVAL", "5")))
_STOP = threading.Event()
_THREAD = None
_LOCK = threading.Lock()
_STATUS = {
    "running": False,
    "interval_seconds": _INTERVAL,
    "last_cycle": None,
    "last_error": None,
    "cycles_completed": 0,
    "last_findings": 0,
    "last_alerts_created": 0,
}


def get_detection_scheduler_status():
    with _LOCK:
        return dict(_STATUS)


def _run_cycle():
    processes = get_running_processes()
    network = get_network_connections()
    packet_findings = drain_port_scan_findings()
    result = run_detection(
        processes=processes,
        connections=network.get("connections", []),
        network_findings=packet_findings,
        persist=True,
    )
    with _LOCK:
        _STATUS.update(
            last_cycle=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            last_error=("; ".join(network.get("errors", [])) or None),
            cycles_completed=_STATUS["cycles_completed"] + 1,
            last_findings=result["findings_detected"],
            last_alerts_created=result["new_alerts_created"],
        )


def _worker():
    logger.info("Automatic detection scheduler started (interval=%ss)", _INTERVAL)
    while not _STOP.is_set():
        started = time.monotonic()
        try:
            _run_cycle()
        except Exception as error:  # Keep the EDR loop alive after a bad cycle.
            logger.exception("Automatic detection cycle failed")
            with _LOCK:
                _STATUS["last_error"] = str(error)
        elapsed = time.monotonic() - started
        _STOP.wait(max(0.1, _INTERVAL - elapsed))
    with _LOCK:
        _STATUS["running"] = False
    logger.info("Automatic detection scheduler stopped")


def start_detection_scheduler():
    global _THREAD
    with _LOCK:
        if _THREAD is not None and _THREAD.is_alive():
            return dict(_STATUS)
        _STOP.clear()
        _THREAD = threading.Thread(
            target=_worker,
            name="zexxraven-detection-scheduler",
            daemon=True,
        )
        _STATUS["running"] = True
        _THREAD.start()
        return dict(_STATUS)


def stop_detection_scheduler(timeout=5):
    _STOP.set()
    thread = _THREAD
    if thread is not None and thread.is_alive():
        thread.join(timeout=timeout)
    with _LOCK:
        _STATUS["running"] = bool(thread and thread.is_alive())
        return dict(_STATUS)
