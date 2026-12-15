# ZEXXRAVEN Automatic Detection Fix

## What this fixes
- Starts a background detection scheduler when ZEXXRAVEN starts.
- Every 5 seconds (configurable with `ZEXXRAVEN_DETECTION_INTERVAL`) it collects process inventory and active network sockets, drains packet-level TCP SYN scan findings, and submits them to the existing detection engine for alert persistence.
- File-integrity events continue to be evaluated immediately by the existing watchdog handlers.
- `/scan/network` and `/scan` remain optional manual scans; automatic process/network detection no longer depends on them.
- The dashboard refreshes its active Alerts and Network pages automatically.
- `/health` exposes scheduler status, last cycle and errors.

## Apply
Extract this overlay into the existing ZEXXRAVEN project root and overwrite the included files. It includes the network-module update already delivered, plus the automatic detection scheduler. Keep your existing `.env`, database, config, and custom detection rules; this overlay does not contain or replace them.

Run with your existing virtual environment: `python run.py`

Expected startup message: `[ZEXXRAVEN] Automatic detection active (every 5 seconds)`. Packet capture additionally requires Scapy and raw-socket permissions. If packet capture cannot start, process/socket snapshot detection still runs and the startup message reports the packet error.

This is host-based monitoring: it sees traffic visible to the Kali host, not arbitrary traffic elsewhere on the VMware NAT network.
