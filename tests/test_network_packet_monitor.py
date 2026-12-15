import unittest

from monitoring.network.packet_monitor import (
    drain_port_scan_findings,
    record_syn_event,
    reset_packet_monitor_state,
)


class PacketScanDetectionTests(unittest.TestCase):
    def setUp(self):
        reset_packet_monitor_state()

    def tearDown(self):
        reset_packet_monitor_state()

    def test_detects_eight_distinct_ports_in_window(self):
        for port in range(20, 28):
            record_syn_event("192.0.2.10", "192.0.2.20", port, timestamp=100.0 + port / 100)
        findings = drain_port_scan_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "NET-010")
        self.assertEqual(findings[0]["evidence"]["unique_port_count"], 8)

    def test_repeated_attempts_to_one_port_do_not_trigger(self):
        for _ in range(20):
            record_syn_event("192.0.2.10", "192.0.2.20", 22, timestamp=100.0)
        self.assertEqual(drain_port_scan_findings(), [])

    def test_attempts_outside_window_do_not_accumulate(self):
        for port in range(20, 24):
            record_syn_event("192.0.2.10", "192.0.2.20", port, timestamp=100.0)
        for port in range(24, 28):
            record_syn_event("192.0.2.10", "192.0.2.20", port, timestamp=120.0)
        self.assertEqual(drain_port_scan_findings(), [])

    def test_sources_are_tracked_independently(self):
        for port in range(20, 24):
            record_syn_event("192.0.2.10", "192.0.2.20", port, timestamp=100.0)
            record_syn_event("192.0.2.11", "192.0.2.20", port, timestamp=100.0)
        self.assertEqual(drain_port_scan_findings(), [])


if __name__ == "__main__":
    unittest.main()
