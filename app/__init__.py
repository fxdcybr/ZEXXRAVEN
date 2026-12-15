from flask import Flask, request, render_template, send_file

from alerts.alert_manager import (
    acknowledge_alert,
    get_alert,
    get_alerts,
    update_alert_status,
)
from alerts.event_manager import get_events
from database.db import initialize_database
from dashboard.dashboard_service import get_dashboard_summary, get_file_activity, get_monitored_files
from reports.report_generator import generate_pdf_report
from detection.engine import run_detection
from detection.rule_config import configure_rule, get_rule_settings
from detection.rule_catalog import get_rule_catalog, get_rule_details
from detection.custom_rule_manager import (
    create_custom_rule, delete_custom_rule, get_custom_rule,
    list_custom_rules, update_custom_rule,
)
from detection.custom_rule_engine import evaluate_custom_rule_sample
from monitoring.network.connection_monitor import get_network_connections
from monitoring.network.packet_monitor import (
    drain_port_scan_findings,
    get_packet_monitor_status,
)
from monitoring.processes.process_monitor import get_running_processes
from monitoring.detection_scheduler import get_detection_scheduler_status
from response.response_manager import (
    block_network_ip,
    get_response_actions,
    quarantine_file,
    restore_quarantined_file,
    terminate_process,
)


def _query_filters():
    return {
        "status": request.args.get("status"),
        "severity": request.args.get("severity"),
        "category": request.args.get("category"),
        "source": request.args.get("source"),
        "rule_id": request.args.get("rule_id"),
        "search": request.args.get("search"),
        "limit": request.args.get("limit", 500, type=int),
    }


def create_app():
    initialize_database()
    app = Flask(__name__)

    @app.route("/")
    def home():
        return {
            "project": "ZEXXRAVEN",
            "status": "running",
            "message": "Linux Host-Based Detection and Response System",
        }

    @app.route("/dashboard")
    def dashboard_page():
        return render_template("dashboard.html")

    @app.route("/dashboard/summary")
    def dashboard_summary():
        return get_dashboard_summary()

    @app.route("/dashboard/files")
    def dashboard_files():
        try:
            results = get_file_activity(request.args.get("limit", 100, type=int))
        except ValueError as error:
            return {"error": str(error)}, 400
        return {"total_events": len(results), "events": results}

    @app.route("/dashboard/files/baseline")
    def dashboard_file_baseline():
        try:
            results = get_monitored_files(request.args.get("limit", 200, type=int))
        except ValueError as error:
            return {"error": str(error)}, 400
        return {"total_files": len(results), "files": results}

    @app.route("/reports/generate")
    def generate_report():
        days = request.args.get("days", 7, type=int)
        include_ai = request.args.get("ai", "false").lower() in {"1", "true", "yes"}
        try:
            pdf, report_data = generate_pdf_report(days=days, include_ai=include_ai)
        except ValueError as error:
            return {"error": str(error)}, 400
        except RuntimeError as error:
            return {"error": str(error)}, 503
        except Exception:
            app.logger.exception("Unable to generate security report")
            return {"error": "Unable to generate security report"}, 500
        filename = f"zexxraven_security_report_{days}d.pdf"
        return send_file(pdf, mimetype="application/pdf", as_attachment=True, download_name=filename)

    @app.route("/health")
    def health():
        return {"status": "healthy", "detection_engine": "active", "automatic_detection": get_detection_scheduler_status()}

    @app.route("/processes")
    def processes():
        process_list = get_running_processes()
        return {"total_processes": len(process_list), "processes": process_list}

    @app.route("/network")
    def network():
        result = get_network_connections()
        result["packet_monitor"] = get_packet_monitor_status()
        return result

    @app.route("/scan/processes", methods=["GET", "POST"])
    def scan_processes():
        process_list = get_running_processes()
        result = run_detection(processes=process_list)
        return {
            "processes_analyzed": result["processes_analyzed"],
            "findings_detected": result["findings_detected"],
            "new_alerts_created": result["new_alerts_created"],
            "duplicates_suppressed": result["duplicates_suppressed"],
            "rules_disabled": result["rules_disabled"],
            "alerts": result["alerts"],
        }

    @app.route("/scan/network")
    def scan_network():
        network_result = get_network_connections()
        result = run_detection(
            connections=network_result["connections"],
        )
        result["collection_errors"] = network_result["errors"]
        result["packet_monitor"] = get_packet_monitor_status()
        return result

    @app.route("/scan")
    def scan_all():
        process_list = get_running_processes()
        network_result = get_network_connections()
        result = run_detection(
            processes=process_list,
            connections=network_result["connections"],
        )
        result["collection_errors"] = network_result["errors"]
        result["packet_monitor"] = get_packet_monitor_status()
        return result

    @app.route("/detection/rules", methods=["GET"])
    def detection_rules():
        return {"rules": get_rule_settings()}

    @app.route("/detection/rules/catalog", methods=["GET"])
    def detection_rule_catalog():
        return {"rules": get_rule_catalog()}

    @app.route("/detection/rules/<rule_id>", methods=["GET"])
    def detection_rule_detail(rule_id):
        details = get_rule_details(rule_id)
        if details is None:
            return {"error": "Detection rule not found"}, 404
        details["configuration"] = get_rule_settings().get(rule_id, {})
        return {"rule": details}

    @app.route("/detection/rules/<rule_id>", methods=["PUT"])
    def update_detection_rule(rule_id):
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not data:
            return {"error": "A JSON object with rule settings is required"}, 400
        allowed_fields = {"enabled", "severity", "threshold", "window_seconds"}
        if set(data) - allowed_fields:
            return {"error": "Unsupported rule configuration field"}, 400
        try:
            updated = configure_rule(
                rule_id,
                enabled=data.get("enabled"),
                severity=data.get("severity"),
                threshold=data.get("threshold"),
                window_seconds=data.get("window_seconds"),
            )
        except ValueError as error:
            return {"error": str(error)}, 400
        except OSError:
            app.logger.exception("Unable to save detection rule configuration")
            return {"error": "Unable to persist rule configuration"}, 500
        return {"rule_id": rule_id, "configuration": updated}

    @app.route("/detection/custom-rules", methods=["GET"])
    def list_custom_detection_rules():
        return {"rules": list_custom_rules()}

    @app.route("/detection/custom-rules", methods=["POST"])
    def create_custom_detection_rule():
        data = request.get_json(silent=True)
        try:
            rule = create_custom_rule(data)
        except ValueError as error:
            return {"error": str(error)}, 400
        except OSError:
            app.logger.exception("Unable to persist custom detection rule")
            return {"error": "Unable to save custom rule"}, 500
        return {"rule": rule}, 201

    @app.route("/detection/custom-rules/<rule_id>", methods=["PUT"])
    def update_custom_detection_rule(rule_id):
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not data:
            return {"error": "A JSON object is required"}, 400
        try:
            rule = update_custom_rule(rule_id, data)
        except ValueError as error:
            return {"error": str(error)}, 400
        except OSError:
            app.logger.exception("Unable to persist custom detection rule")
            return {"error": "Unable to save custom rule"}, 500
        if rule is None:
            return {"error": "Custom rule not found"}, 404
        return {"rule": rule}

    @app.route("/detection/custom-rules/<rule_id>", methods=["DELETE"])
    def delete_custom_detection_rule(rule_id):
        try:
            deleted = delete_custom_rule(rule_id)
        except OSError:
            app.logger.exception("Unable to persist custom detection rule deletion")
            return {"error": "Unable to delete custom rule"}, 500
        if not deleted:
            return {"error": "Custom rule not found"}, 404
        return {"deleted": True, "rule_id": rule_id}

    @app.route("/detection/custom-rules/test", methods=["POST"])
    def test_custom_detection_rule():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("rule"), dict) or not isinstance(data.get("event"), dict):
            return {"error": "rule and event JSON objects are required"}, 400
        try:
            result = evaluate_custom_rule_sample(data["rule"], data["event"])
        except ValueError as error:
            return {"error": str(error)}, 400
        return result

    @app.route("/alerts", methods=["GET"])
    def alerts():
        try:
            stored_alerts = get_alerts(**_query_filters())
        except ValueError as error:
            return {"error": str(error)}, 400
        return {"total_alerts": len(stored_alerts), "alerts": stored_alerts}

    @app.route("/alerts/<int:alert_id>", methods=["GET"])
    def alert_detail(alert_id):
        alert = get_alert(alert_id)
        if not alert:
            return {"error": "Alert not found"}, 404
        return {"alert": alert}

    @app.route("/alerts/<int:alert_id>/acknowledge", methods=["POST"])
    def acknowledge_alert_route(alert_id):
        if not acknowledge_alert(alert_id):
            return {"error": "Alert not found"}, 404
        return {
            "alert_id": alert_id,
            "status": "Investigating",
            "message": "Alert acknowledged successfully",
        }

    @app.route("/alerts/<int:alert_id>/status", methods=["POST"])
    def change_alert_status(alert_id):
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "status" not in data:
            return {"error": "Missing status field"}, 400
        try:
            updated = update_alert_status(alert_id, data["status"])
        except ValueError as error:
            return {"error": str(error)}, 400
        if not updated:
            return {"error": "Alert not found"}, 404
        return {
            "alert_id": alert_id,
            "status": data["status"],
            "message": "Alert status updated successfully",
        }

    @app.route("/response/actions", methods=["GET"])
    def response_actions():
        try:
            results = get_response_actions(request.args.get("limit", 100, type=int))
        except ValueError as error:
            return {"error": str(error)}, 400
        return {"total_actions": len(results), "actions": results}

    @app.route("/response/process/terminate", methods=["POST"])
    def response_terminate_process():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "pid" not in data:
            return {"error": "A JSON object containing pid is required"}, 400
        try:
            result = terminate_process(data["pid"], confirm=data.get("confirm") is True)
        except ValueError as error:
            return {"error": str(error)}, 400
        except (OSError, PermissionError) as error:
            return {"error": str(error)}, 403
        return result

    @app.route("/response/files/quarantine", methods=["POST"])
    def response_quarantine_file():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not data.get("filepath"):
            return {"error": "A JSON object containing filepath is required"}, 400
        try:
            result = quarantine_file(data["filepath"], confirm=data.get("confirm") is True)
        except ValueError as error:
            return {"error": str(error)}, 400
        except (OSError, PermissionError) as error:
            return {"error": str(error)}, 400
        return result

    @app.route("/response/files/restore", methods=["POST"])
    def response_restore_file():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "action_id" not in data:
            return {"error": "A JSON object containing action_id is required"}, 400
        try:
            result = restore_quarantined_file(data["action_id"], confirm=data.get("confirm") is True)
        except ValueError as error:
            return {"error": str(error)}, 400
        except (OSError, FileExistsError) as error:
            return {"error": str(error)}, 400
        return result

    @app.route("/response/network/block", methods=["POST"])
    def response_block_network():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not data.get("ip"):
            return {"error": "A JSON object containing ip is required"}, 400
        try:
            result = block_network_ip(data["ip"], confirm=data.get("confirm") is True)
        except ValueError as error:
            return {"error": str(error)}, 400
        except OSError as error:
            return {"error": str(error)}, 403
        return result

    @app.route("/response/network/unblock", methods=["POST"])
    def response_unblock_network():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not data.get("ip"):
            return {"error": "A JSON object containing ip is required"}, 400
        try:
            result = block_network_ip(data["ip"], confirm=data.get("confirm") is True, unblock=True)
        except ValueError as error:
            return {"error": str(error)}, 400
        except OSError as error:
            return {"error": str(error)}, 403
        return result

    @app.route("/events", methods=["GET"])
    def events():
        try:
            results = get_events(
                event_type=request.args.get("event_type"),
                severity=request.args.get("severity"),
                source=request.args.get("source"),
                alert_id=request.args.get("alert_id", type=int),
                rule_id=request.args.get("rule_id"),
                search=request.args.get("search"),
                limit=request.args.get("limit", 100, type=int),
            )
        except ValueError as error:
            return {"error": str(error)}, 400
        return {"total_events": len(results), "events": results}

    return app
