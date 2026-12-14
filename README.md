# ZEXXRAVEN

**Observe. Detect. Respond.**

ZEXXRAVEN is an educational, Linux-focused Host-Based Endpoint Detection and Response (H-EDR) project. It collects selected host telemetry, evaluates configurable rules, records security findings, and provides a web dashboard for alert investigation and basic response workflows.

> **Project status:** Core modules and the Windows-side automated test suite have been developed. Linux/Kali validation is still required before describing the project as production-ready. This is an academic/educational security tool, not a replacement for a commercial EDR or a hardened security product.

## Features

- **Process monitoring:** inventory and selected process telemetry, with rule-based suspicious-process detection.
- **File Integrity Monitoring (FIM):** monitor configured paths for file creation, modification and deletion, including offline-change checks where supported.
- **Network monitoring:** inspect host network connections and evaluate configured network detection rules.
- **Detection engine:** normalize findings from monitoring components, apply enabled rules and produce alerts.
- **Custom detection rules:** manage user-defined rules through the application interface/API.
- **Alert management:** review, filter and update alert status.
- **Event logging:** persist security events and relevant audit activity.
- **Incident response:** controlled response actions with confirmation and audit records.
- **Dashboard:** Flask-based web interface for monitoring and investigation.
- **Reporting:** locally generated PDF reports, with optional Gemini-assisted analysis.

## Architecture

The application is organized into modules for monitoring, detection, alert/event management, response, database persistence, dashboard/API routes and report generation. SQLite is used for local persistence. The core monitoring and detection workflow does not require Gemini; Gemini is optional and is used only to enrich report analysis.

## Technology

- Python 3
- Flask
- psutil
- watchdog
- SQLite
- ReportLab
- python-dotenv
- Google Gemini API (optional, via REST)

## Platform and limitations

ZEXXRAVEN is designed for Linux hosts, with Kali Linux used for the intended demonstration environment. Development and some automated testing have also been performed on Windows. Passing tests on Windows does **not** establish that every monitor or response action works on Linux. Validate permissions, process visibility, filesystem events, network telemetry and response behaviour on the target Linux distribution.

The project is intended for controlled labs and educational demonstrations. Detection is rule-based and limited to the behaviours covered by the implemented rules. It does not guarantee detection of all attacks, and alerts require analyst validation. Run it with the minimum privileges needed; do not expose the dashboard to untrusted networks.

## Requirements

- Linux host for the intended EDR operation
- Python 3.10 or newer recommended
- `python3-venv` and `python3-pip`
- Network access only if installing dependencies or using optional Gemini analysis

## Installation

Clone the repository:

```bash
git clone https://github.com/fxdcybr/ZEXXRAVEN.git
cd ZEXXRAVEN
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Create local configuration:

```bash
cp .env.example .env
```

Edit `.env` only if you want Gemini-assisted report analysis. Keep the API key private and never commit `.env`.

Start the application:

```bash
python run.py
```

Open the dashboard at `http://127.0.0.1:5000` on the same machine. Keep it bound to localhost for a local demonstration unless you have deliberately configured and secured remote access.

## Configuration

Environment variables:

| Variable | Required | Description |
|---|---:|---|
| `GEMINI_API_KEY` | No | Google Gemini API key for optional report analysis. |
| `GEMINI_MODEL` | No | Gemini model ID supported by the API key; the application has a default if omitted. |
| `ZEXXRAVEN_DB_PATH` | No | Optional override for the SQLite database path, useful for isolated tests. |

The `.env.example` file contains placeholders only. Do not put real credentials in source control, screenshots, issue reports or demo recordings.

## Testing

Run the automated test suite:

```bash
pytest -v
```

Some tests may be platform-dependent or skipped when the host operating system does not support a particular operation. For a Linux demonstration, also perform manual validation on Kali or another supported Linux test host. Do not treat the automated suite alone as proof of end-to-end Linux EDR effectiveness.

## Safe demonstration guidance

Use isolated virtual machines and a host-only virtual network for multi-machine testing. Generate benign, controlled activity against systems you own or are explicitly authorized to test. Examples include a port scan against the lab host, creating/modifying/deleting a file in a monitored test directory, starting a test process, and generating controlled CPU load. Confirm the expected telemetry and alert before demonstrating response actions. Avoid destructive payloads and do not test against public or third-party systems.

## Repository hygiene

The repository intentionally excludes local secrets, virtual environments, databases, runtime custom rules, logs, caches and generated reports. Runtime data is created locally and should not be committed. Review `git status` before every commit.

## License

No open-source license is currently declared. Unless a license is added to this repository, the source remains subject to the default copyright rules; public visibility alone does not grant permission to reuse, modify or redistribute it.

---

**ZEXXRAVEN — Observe. Detect. Respond.**
