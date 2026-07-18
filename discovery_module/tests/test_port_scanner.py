import ipaddress
import unittest

from discovery_module.port_scanner import (
    TcpScanConfig,
    UdpDiscoveryConfig,
    UdpDiscoveryReport,
    scan_tcp_ports,
    scan_udp_ports,
    TOP_1000_UDP_PORTS,
    _udp_probe_payload,
    _UDP_PORT_PAYLOADS,
)
from discovery_module.target_parser import Target


class TestTcpPortScanner(unittest.TestCase):
    def test_basic_open_closed(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")

        def connector(host, port, timeout):
            return port == 22

        report = scan_tcp_ports(
            target,
            ports=[22, 80, 443],
            config=TcpScanConfig(phantom_check=False),
            connector=connector,
        )

        self.assertEqual(report.open_ports, [22])
        self.assertEqual(report.closed_ports, [80, 443])
        self.assertFalse(report.phantom_detected)

    def test_phantom_detection(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.2"), kind="ip", source="10.0.10.2")
        phantom_ports = (65000, 65001, 65002, 65003)

        def connector(host, port, timeout):
            return port in phantom_ports

        config = TcpScanConfig(
            phantom_check=True,
            phantom_probe_ports=phantom_ports,
            phantom_min_open=3,
            phantom_open_ratio=0.75,
        )

        report = scan_tcp_ports(target, ports=[80], config=config, connector=connector)

        self.assertTrue(report.phantom_detected)
        self.assertTrue(set(phantom_ports).issubset(set(report.open_ports)))

    def test_invalid_port_range(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.3"), kind="ip", source="10.0.10.3")

        with self.assertRaises(ValueError):
            scan_tcp_ports(target, ports=[0, 22])

    def test_phantom_threshold_not_met(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.4"), kind="ip", source="10.0.10.4")
        phantom_ports = (65000, 65001, 65002, 65003)

        def connector(host, port, timeout):
            return port in (65000, 65001)

        config = TcpScanConfig(
            phantom_check=True,
            phantom_probe_ports=phantom_ports,
            phantom_min_open=3,
            phantom_open_ratio=0.75,
        )

        report = scan_tcp_ports(target, ports=[80], config=config, connector=connector)

        self.assertFalse(report.phantom_detected)
        self.assertEqual(sorted(report.open_ports), [65000, 65001])

    def test_connector_exception_counts_as_closed(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.5"), kind="ip", source="10.0.10.5")

        def connector(host, port, timeout):
            if port == 22:
                raise OSError("connection error")
            return False

        report = scan_tcp_ports(
            target,
            ports=[22, 80],
            config=TcpScanConfig(phantom_check=False),
            connector=connector,
        )

        self.assertEqual(report.open_ports, [])
        self.assertEqual(report.closed_ports, [22, 80])


class TestUdpPortScanner(unittest.TestCase):
    """Tests for the UDP port-discovery scanner."""

    def _target(self, ip: str = "10.0.10.1") -> Target:
        return Target(value=ipaddress.IPv4Address(ip), kind="ip", source=ip)

    def test_basic_open_closed_open_filtered(self) -> None:
        """Prober returns distinct statuses; report categorises correctly."""
        def prober(host, port, timeout):
            if port == 53:
                return "open"
            if port == 80:
                return "closed"
            return "open|filtered"

        report = scan_udp_ports(
            self._target(),
            ports=[53, 80, 161],
            config=UdpDiscoveryConfig(retries=1, max_workers=4),
            prober=prober,
        )
        self.assertEqual(report.open_ports, [53])
        self.assertEqual(report.closed_ports, [80])
        self.assertEqual(report.open_filtered_ports, [161])
        self.assertFalse(report.open_filtered_capped)

    def test_defaults_to_all_65535(self) -> None:
        """When ports=None, all 65535 ports are scanned."""
        scanned = []

        def prober(host, port, timeout):
            scanned.append(port)
            return "closed"

        report = scan_udp_ports(
            self._target(),
            config=UdpDiscoveryConfig(retries=1, max_workers=500),
            prober=prober,
        )
        self.assertEqual(len(report.scanned_ports), 65535)
        self.assertEqual(report.scanned_ports[0], 1)
        self.assertEqual(report.scanned_ports[-1], 65535)

    def test_open_filtered_capping(self) -> None:
        """When open|filtered count exceeds max_open_filtered, it is capped."""
        def prober(host, port, timeout):
            return "open|filtered"

        report = scan_udp_ports(
            self._target(),
            ports=range(1, 1001),
            config=UdpDiscoveryConfig(retries=1, max_workers=100, max_open_filtered=50),
            prober=prober,
        )
        self.assertEqual(len(report.open_filtered_ports), 50)
        self.assertTrue(report.open_filtered_capped)

    def test_retries_on_ambiguous(self) -> None:
        """Prober is retried when result is ambiguous (open|filtered)."""
        calls = {53: 0}

        def prober(host, port, timeout):
            calls[53] += 1
            if calls[53] >= 3:
                return "open"
            return "open|filtered"

        report = scan_udp_ports(
            self._target(),
            ports=[53],
            config=UdpDiscoveryConfig(retries=3, max_workers=1),
            prober=prober,
        )
        self.assertEqual(report.open_ports, [53])
        self.assertEqual(report.open_filtered_ports, [])
        self.assertGreaterEqual(calls[53], 3)

    def test_invalid_port_raises(self) -> None:
        """Ports out of 1-65535 range raise ValueError."""
        with self.assertRaises(ValueError):
            scan_udp_ports(self._target(), ports=[0, 53], prober=lambda h, p, t: "closed")

    def test_on_progress_called(self) -> None:
        """on_progress callback fires at expected intervals."""
        progress_msgs = []

        def prober(host, port, timeout):
            return "closed"

        scan_udp_ports(
            self._target(),
            ports=range(1, 3001),
            config=UdpDiscoveryConfig(retries=1, max_workers=100),
            prober=prober,
            on_progress=lambda msg: progress_msgs.append(msg),
        )
        # Should have progress messages at multiples of 1000
        self.assertTrue(len(progress_msgs) >= 2)

    def test_top_1000_ports_constant(self) -> None:
        """TOP_1000_UDP_PORTS is sorted, unique, and within valid range."""
        self.assertEqual(list(TOP_1000_UDP_PORTS), sorted(TOP_1000_UDP_PORTS))
        self.assertEqual(len(TOP_1000_UDP_PORTS), len(set(TOP_1000_UDP_PORTS)))
        self.assertTrue(all(1 <= p <= 65535 for p in TOP_1000_UDP_PORTS))


class TestUdpProbePayloads(unittest.TestCase):
    def test_new_ports_have_dedicated_payloads(self):
        """All new ports must have non-trivial payloads (not just \\x00 fallback)."""
        for port in (69, 88, 137, 514, 47808):
            payload = _udp_probe_payload(port)
            self.assertGreater(len(payload), 1,
                               f"Port {port} payload too short: {payload!r}")
            self.assertIn(port, _UDP_PORT_PAYLOADS,
                          f"Port {port} not in _UDP_PORT_PAYLOADS dict")

    def test_tftp_rrq_format(self):
        payload = _udp_probe_payload(69)
        self.assertEqual(payload[:2], b"\x00\x01", "TFTP opcode must be 0x0001 (RRQ)")
        self.assertIn(b"octet\x00", payload, "TFTP mode must be 'octet'")

    def test_kerberos_as_req_application_tag(self):
        payload = _udp_probe_payload(88)
        self.assertEqual(payload[0:1], b"\x6a", "KRB5 AS-REQ must start with APPLICATION [10] = 0x6a")

    def test_netbios_ns_query_structure(self):
        payload = _udp_probe_payload(137)
        # Transaction ID (2) + flags (2) + counts (8) + name label
        self.assertGreaterEqual(len(payload), 12)
        # Flags should indicate query with recursion desired: 0x0110
        self.assertEqual(payload[2:4], b"\x01\x10", "NetBIOS NS flags must be 0x0110")
        # Questions count = 1
        self.assertEqual(payload[4:6], b"\x00\x01")

    def test_syslog_rfc3164_format(self):
        payload = _udp_probe_payload(514)
        self.assertTrue(payload.startswith(b"<"), "Syslog payload must start with '<'")
        self.assertIn(b">", payload, "Syslog PRI must be terminated with '>'")

    def test_bacnet_who_is_format(self):
        payload = _udp_probe_payload(47808)
        self.assertEqual(payload[0:1], b"\x81", "BACnet/IP BVLC type must be 0x81")
        self.assertEqual(payload[1:2], b"\x0b", "BACnet/IP function must be 0x0b (Unicast-NPDU)")
        # Length field = total packet length = 8
        length = int.from_bytes(payload[2:4], "big")
        self.assertEqual(length, len(payload), "BVLC length field must match actual packet size")
        # APDU: service = Who-Is (0x08)
        self.assertEqual(payload[7:8], b"\x08", "BACnet APDU service must be Who-Is (0x08)")

    def test_existing_payloads_unchanged(self):
        """Pre-existing payloads (DNS, NTP, SNMP, IKE, SSDP, mDNS) still present."""
        for port in (53, 123, 161, 500, 1900, 5353):
            self.assertIn(port, _UDP_PORT_PAYLOADS, f"Port {port} missing from payload dict")


if __name__ == "__main__":
    unittest.main()
