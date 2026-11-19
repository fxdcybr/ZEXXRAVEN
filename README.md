# ZEXXRAVEN

**Observe. Detect. Respond.**

ZEXXRAVEN is a lightweight, Linux-based Host-Based Endpoint Detection and Response (EDR) tool designed to monitor system activity, detect suspicious behavior, generate security alerts, and provide basic incident response capabilities.

## Project Overview

ZEXXRAVEN aims to provide host-level security monitoring through a modular Python-based architecture. It monitors processes, file activity, and network connections, analyzes events using configurable detection rules, and allows users to investigate and respond to suspicious activity through a web-based dashboard.

## Core Features

- Process monitoring
- File Integrity Monitoring (FIM)
- Network connection monitoring
- Rule-based detection engine
- Security alert management
- Incident response capabilities
- Event logging and audit trail
- SQLite-based persistent storage
- Web-based monitoring dashboard
- PDF security report generation
- Optional Gemini AI-powered report analysis

## Technology Stack

- **Language:** Python
- **Web Framework:** Flask
- **Database:** SQLite
- **System Monitoring:** psutil
- **File Monitoring:** watchdog
- **File Hashing:** hashlib
- **Report Generation:** ReportLab
- **AI Integration:** Gemini API (optional)

## Target Platform

- Linux
- Kali Linux (initial development and testing platform)

Development is performed on Windows using Visual Studio Code, with Linux compatibility maintained throughout development and testing.

## Project Development Status

**Status: Initial Setup**

- [x] Development environment setup
- [x] Git repository initialization
- [x] GitHub repository creation
- [ ] Project structure
- [ ] Core application foundation
- [ ] Process monitoring
- [ ] File Integrity Monitoring
- [ ] Network monitoring
- [ ] Detection engine
- [ ] Alert management
- [ ] Incident response
- [ ] Web dashboard
- [ ] Report generation
- [ ] Testing and finalization

## Project Philosophy

- Functionality first, UI second, polishing last.
- Lightweight and modular architecture.
- Core detection functionality must work without internet access.
- AI integration is optional and must not be a dependency for core security functionality.
- Avoid unnecessary infrastructure and dependencies.
- Prioritize practical security monitoring and controlled testing.

---

**ZEXXRAVEN — Observe. Detect. Respond.**