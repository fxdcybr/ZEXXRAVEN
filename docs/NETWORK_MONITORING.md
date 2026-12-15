# Network monitoring notes

ZEXXRAVEN uses two complementary data sources:

- `psutil.net_connections()` provides a snapshot of local sockets and process context.
- `monitoring/network/packet_monitor.py` observes inbound TCP SYN packets so short-lived attempts to closed ports can be counted.

## Port-scan rule NET-010

The default threshold is 8 distinct destination TCP ports from one source IP to this host within 10 seconds. Repeated SYNs to the same port do not increase the distinct-port count. Outbound SYN traffic is excluded by checking that the packet destination belongs to a local interface.

The rule is configurable through `config/detection_rules.json`:
- `enabled`: enable/disable NET-010
- `severity`: alert severity
- `threshold`: distinct destination ports required (3–100)
- `window_seconds`: rolling observation window (default 10)

## Packet capture prerequisites

Install dependencies with `pip install -r requirements.txt`. Scapy packet capture requires raw-packet capture privileges and a supported capture backend:
- Linux: run with the required packet-capture capability/privilege.
- Windows: install Npcap and run the terminal with capture permissions.

If capture cannot start, ZEXXRAVEN continues running its normal socket-based monitoring. The `/network` and `/scan/network` responses expose `packet_monitor.available`, `packet_monitor.running`, and `packet_monitor.error`. A successful socket snapshot does not mean packet capture is active.

## Focused lab validation

1. Start ZEXXRAVEN and confirm `/network` reports `packet_monitor.running: true`.
2. From an authorized lab VM, run a TCP connect scan against the ZEXXRAVEN host.
3. Run `/scan/network` after the scan. A qualifying scan should produce NET-010.
4. Verify ordinary single-port connections do not trigger NET-010.

NET-010 is a scanning-behaviour indicator, not proof of compromise.
