from flask import Flask, request

from monitoring.processes.process_monitor import get_running_processes
from detection.process_rules import analyze_processes
from alerts.alert_manager import (
    save_alert,
    get_alerts,
    update_alert_status
)


def create_app():
    app = Flask(__name__)

    @app.route("/")
    def home():
        return {
            "project": "ZEXXRAVEN",
            "status": "running",
            "message": "Linux Host-Based Detection and Response System"
        }

    @app.route("/health")
    def health():
        return {
            "status": "healthy"
        }

    @app.route("/processes")
    def processes():
        process_list = get_running_processes()

        return {
            "total_processes": len(process_list),
            "processes": process_list
        }

    @app.route("/scan/processes")
    def scan_processes():
        process_list = get_running_processes()
        findings = analyze_processes(process_list)

        saved_alerts = []
        duplicates = 0

        for finding in findings:
            result = save_alert(finding)

            if result["duplicate"]:
                duplicates += 1

            saved_alerts.append({
                "alert_id": result["alert_id"],
                "duplicate": result["duplicate"],
                "finding": finding
            })

        return {
            "processes_analyzed": len(process_list),
            "findings_detected": len(findings),
            "new_alerts_created": len(findings) - duplicates,
            "duplicates_suppressed": duplicates,
            "alerts": saved_alerts
        }

    @app.route("/alerts")
    def alerts():
        stored_alerts = get_alerts()

        return {
            "total_alerts": len(stored_alerts),
            "alerts": stored_alerts
        }

    @app.route("/alerts/<int:alert_id>/status", methods=["POST"])
    def change_alert_status(alert_id):
        data = request.get_json()

        if not data or "status" not in data:
            return {
                "error": "Missing status field"
            }, 400

        try:
            updated = update_alert_status(
                alert_id,
                data["status"]
            )

        except ValueError as error:
            return {
                "error": str(error)
            }, 400

        if not updated:
            return {
                "error": "Alert not found"
            }, 404

        return {
            "alert_id": alert_id,
            "status": data["status"],
            "message": "Alert status updated successfully"
        }

    return app