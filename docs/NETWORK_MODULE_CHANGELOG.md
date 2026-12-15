# Network module update

## Included changes
- Hardened psutil socket collection and process metadata lookups.
- Added optional Scapy-based inbound TCP SYN telemetry.
- Added NET-010: distinct inbound TCP destination-port threshold per source/target pair.
- Added configurable NET-010 threshold and time window.
- Wired packet findings into the existing detection and alert pipeline.
- Exposed packet capture status in `/network`, `/scan/network`, and `/scan`.
- Downgraded process-name-only scanner-tool detection to Low and removed `ping` from scanner-tool indicators.

## Important runtime limitation
Packet capture is separate from the psutil socket snapshot. Scapy must be installed and the process must have packet-capture permissions. On Windows, install Npcap. On Linux, grant raw-packet capture permission or run the capture component with appropriate privileges. If packet capture is unavailable, normal socket monitoring continues and the API reports the reason.

## Validation performed on this patch
- Python compilation passed for all changed Python modules.
- Four unit tests passed for threshold detection, repeated same-port traffic, expired windows, and source isolation.
- A detection-engine integration check confirmed NET-010 findings pass through `run_detection()` normalization.
- A live Scapy capture has not been exercised in this build environment; validate it on the Kali/Mint lab before claiming live port-scan detection.
