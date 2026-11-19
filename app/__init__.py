from flask import Flask
from monitoring.processes.process_monitor import get_running_processes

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

    return app