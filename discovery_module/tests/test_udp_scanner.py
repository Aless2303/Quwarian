import ipaddress
import unittest

from discovery_module.udp_scanner import (
    UdpScanConfig,
    default_udp_probes,
    scan_udp_probes,
)
from discovery_module.target_parser import Target


class TestUdpScanner(unittest.TestCase):
    def test_default_probes_include_required_ports(self) -> None:
        probes = default_udp_probes()
        ports = {probe.port for probe in probes}
        self.assertTrue({53, 161, 500, 1194}.issubset(ports))

    def test_probe_response_sets_open(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")

        def sender(host, port, payload, timeout):
            if port == 53:
                return b"response"
            return None

        probes = [probe for probe in default_udp_probes() if probe.port in (53, 161)]
        report = scan_udp_probes(target, probes=probes, sender=sender)

        statuses = {result.probe.port: result.status for result in report.results}
        self.assertEqual(statuses[53], "open")
        self.assertEqual(statuses[161], "open|filtered")

    def test_retry_logic(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.2"), kind="ip", source="10.0.10.2")
        calls = {53: 0}

        def sender(host, port, payload, timeout):
            calls[port] += 1
            if calls[port] == 2:
                return b"response"
            return None

        probe = [probe for probe in default_udp_probes() if probe.port == 53]
        report = scan_udp_probes(target, probes=probe, sender=sender, config=UdpScanConfig(retries=2))

        self.assertEqual(report.results[0].status, "open")
        self.assertEqual(calls[53], 2)

    def test_closed_status_on_connection_refused(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.3"), kind="ip", source="10.0.10.3")

        def sender(host, port, payload, timeout):
            raise ConnectionRefusedError("icmp unreachable")

        probe = [probe for probe in default_udp_probes() if probe.port == 53]
        report = scan_udp_probes(target, probes=probe, sender=sender)

        self.assertEqual(report.results[0].status, "closed")


if __name__ == "__main__":
    unittest.main()
