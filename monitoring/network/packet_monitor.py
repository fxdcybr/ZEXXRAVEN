"""Optional packet-level telemetry for inbound TCP port-scan detection.

The socket-table collector remains the source for process/socket context. This
module observes inbound TCP SYN packets because short-lived/failed attempts
are not reliably represented in psutil.net_connections().
"""
from collections import defaultdict, deque
from detection.rule_config import get_rule_config
from datetime import datetime, timezone
import threading
import time
import socket
import psutil

try:
    from scapy.all import AsyncSniffer, IP, IPv6, TCP
except ImportError:  # Packet monitoring is optional until Scapy is installed.
    AsyncSniffer = IP = IPv6 = TCP = None

_WINDOW_SECONDS = 10
_THRESHOLD_PORTS = 8
_LOCK = threading.RLock()
_ATTEMPTS = defaultdict(deque)
_ALERTED = {}
_FINDINGS = deque(maxlen=100)
_SNIFFER = None
_LOCAL_IPS = set()
_STATUS = {"available": AsyncSniffer is not None, "running": False, "error": None}


def record_syn_event(source_ip, destination_ip, destination_port, timestamp=None):
    """Record one inbound SYN; separated for deterministic unit testing."""
    if not source_ip or not destination_ip:
        return
    try:
        port = int(destination_port)
    except (TypeError, ValueError):
        return
    if not 1 <= port <= 65535:
        return

    now = time.monotonic() if timestamp is None else float(timestamp)
    rule_config = get_rule_config("NET-010")
    window_seconds = max(1, int(rule_config.get("window_seconds", _WINDOW_SECONDS)))
    threshold = max(3, int(rule_config.get("threshold", _THRESHOLD_PORTS)))
    key = (str(source_ip), str(destination_ip))
    with _LOCK:
        attempts = _ATTEMPTS[key]
        while attempts and now - attempts[0][0] > window_seconds:
            attempts.popleft()
        attempts.append((now, port))
        unique_ports = sorted({item[1] for item in attempts})
        last_alert = _ALERTED.get(key)
        if len(unique_ports) >= threshold and (
            last_alert is None or now - last_alert > window_seconds
        ):
            _ALERTED[key] = now
            timestamp_text = datetime.now(timezone.utc).isoformat(timespec="seconds")
            _FINDINGS.append({
                "rule_id": "NET-010",
                "title": "Inbound TCP Port Scan Detected",
                "severity": "High",
                "category": "Network",
                "source": "Network Packet Monitoring",
                "description": (
                    f"Source {source_ip} attempted TCP connections to "
                    f"{len(unique_ports)} distinct ports on {destination_ip} "
                    f"within {window_seconds} seconds."
                ),
                "timestamp": timestamp_text,
                "evidence": {
                    "source_ip": str(source_ip),
                    "destination_ip": str(destination_ip),
                    "destination_ports": unique_ports,
                    "unique_port_count": len(unique_ports),
                    "window_seconds": window_seconds,
                    "threshold": threshold,
                    "protocol": "TCP",
                    "event_type": "inbound_syn",
                },
            })


def _refresh_local_addresses():
    global _LOCAL_IPS
    addresses = {"127.0.0.1", "::1"}
    try:
        for interface_addresses in psutil.net_if_addrs().values():
            for address in interface_addresses:
                if address.family in (socket.AF_INET, socket.AF_INET6):
                    addresses.add(address.address.split("%", 1)[0])
    except (psutil.Error, OSError):
        pass
    _LOCAL_IPS = addresses


def _handle_packet(packet):
    if TCP is None or TCP not in packet:
        return
    tcp = packet[TCP]
    # Initial SYN only; exclude SYN-ACK responses.
    if int(tcp.flags) & 0x02 and not (int(tcp.flags) & 0x10):
        if IP in packet:
            source, destination = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            source, destination = packet[IPv6].src, packet[IPv6].dst
        else:
            return
        # Only count traffic addressed to this host; ignore outbound scans.
        if _LOCAL_IPS and destination not in _LOCAL_IPS:
            return
        record_syn_event(source, destination, tcp.dport)


def start_packet_monitor(interface=None):
    """Start best-effort packet capture. Raw-capture privileges are required."""
    global _SNIFFER
    if AsyncSniffer is None:
        _STATUS.update(available=False, running=False,
                       error="Scapy is not installed; packet monitoring is unavailable.")
        return _STATUS.copy()
    with _LOCK:
        if _STATUS["running"]:
            return _STATUS.copy()
        try:
            _refresh_local_addresses()
            kwargs = {"filter": "tcp", "prn": _handle_packet, "store": False}
            if interface:
                kwargs["iface"] = interface
            _SNIFFER = AsyncSniffer(**kwargs)
            _SNIFFER.start()
            _STATUS.update(available=True, running=True, error=None)
        except Exception as error:
            _SNIFFER = None
            _STATUS.update(available=True, running=False, error=str(error))
    return _STATUS.copy()


def stop_packet_monitor():
    global _SNIFFER
    with _LOCK:
        if _SNIFFER is not None:
            try:
                _SNIFFER.stop()
            except Exception:
                pass
        _SNIFFER = None
        _STATUS["running"] = False
    return _STATUS.copy()


def get_packet_monitor_status():
    return _STATUS.copy()


def drain_port_scan_findings():
    with _LOCK:
        findings = list(_FINDINGS)
        _FINDINGS.clear()
    return findings


def reset_packet_monitor_state():
    """Reset in-memory state; intended for tests."""
    with _LOCK:
        _ATTEMPTS.clear()
        _ALERTED.clear()
        _FINDINGS.clear()
