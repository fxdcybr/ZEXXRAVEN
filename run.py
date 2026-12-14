from app import create_app
from config import FIM_ENABLED, MONITORED_DIRECTORIES
from monitoring.files.file_monitor import start_file_monitors, stop_file_monitors


app = create_app()


if __name__ == "__main__":
    fim_observers = []

    if FIM_ENABLED:
        fim_observers = start_file_monitors(MONITORED_DIRECTORIES)

    try:
        # Disable the reloader so FIM observers are not started twice.
        app.run(
            host="127.0.0.1",
            port=5000,
            debug=True,
            use_reloader=False
        )
    finally:
        stop_file_monitors(fim_observers)
