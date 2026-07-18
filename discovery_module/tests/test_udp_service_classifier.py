"""Tests for the UDP service classifier (Phase 2)."""
import ipaddress
import struct
import unittest
from typing import Dict, List, Optional, Tuple

from discovery_module.target_parser import Target
from discovery_module.udp_service_classifier import (
    UdpClassificationConfig,
    UdpClassificationReport,
    UdpClassifiedPort,
    UdpServiceProbe,
    UDP_SERVICE_PROBES,
    classify_udp_services,
)


def _target(ip: str = "10.0.10.1") -> Target:
    return Target(value=ipaddress.IPv4Address(ip), kind="ip", source=ip)


def _make_dns_response() -> bytes:
    """Minimal valid DNS response (QR=1)."""
    txid = b"\x1a\x2b"
    flags = struct.pack("!H", 0x8180)
    counts = struct.pack("!HHHH", 1, 1, 0, 0)
    return txid + flags + counts + b"\x00" * 20


def _make_snmp_response() -> bytes:
    """Minimal valid SNMP get-response (starts with SEQUENCE tag 0x30)."""
    return b"\x30\x20\x02\x01\x01" + b"\x00" * 29


def _make_ntp_response() -> bytes:
    """Minimal valid NTP v4 response."""
    pkt = bytearray(48)
    pkt[0] = 0x24  # version=4, mode=4 (server)
    return bytes(pkt)


def _make_ike_response() -> bytes:
    """Minimal valid IKEv2 response (major version=2)."""
    resp = bytearray(28)
    resp[17] = 0x20  # major=2
    return bytes(resp)


class TestClassifyUdpServices(unittest.TestCase):
    """Tests for classify_udp_services using injectable senders."""

    def test_dns_on_default_port(self) -> None:
        """DNS probe on port 53 with valid response is classified."""
        dns_resp = _make_dns_response()

        def sender(host, port, payload, timeout):
            if port == 53:
                return dns_resp
            return None

        report = classify_udp_services(
            _target(),
            [53],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
        )

        self.assertEqual(len(report.classified), 1)
        self.assertEqual(report.classified[0].port, 53)
        self.assertEqual(report.classified[0].service, "dns")
        self.assertEqual(report.unclassified, [])
        self.assertEqual(report.service_map, {"dns": [53]})

    def test_snmp_on_default_port(self) -> None:
        """SNMP probe on port 161 with valid response is classified."""
        snmp_resp = _make_snmp_response()

        def sender(host, port, payload, timeout):
            if port == 161:
                return snmp_resp
            return None

        report = classify_udp_services(
            _target(),
            [161],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
        )

        self.assertEqual(len(report.classified), 1)
        self.assertEqual(report.classified[0].service, "snmp")

    def test_unclassified_port(self) -> None:
        """Port with no probe response ends up in unclassified."""
        def sender(host, port, payload, timeout):
            return None

        report = classify_udp_services(
            _target(),
            [9999],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
        )

        self.assertEqual(report.classified, [])
        self.assertEqual(report.unclassified, [9999])

    def test_first_match_wins(self) -> None:
        """If a port matches multiple probes, only the first one wins."""
        dns_resp = _make_dns_response()

        # Port 53 will match the dns probe first
        def sender(host, port, payload, timeout):
            return dns_resp

        report = classify_udp_services(
            _target(),
            [53],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
        )

        self.assertEqual(len(report.classified), 1)
        self.assertEqual(report.classified[0].service, "dns")

    def test_validator_rejection_tries_next(self) -> None:
        """Probe whose validator rejects the response is skipped."""
        # Build a custom probe list: probe_a rejects, probe_b accepts
        calls: Dict[str, int] = {"a": 0, "b": 0}

        probe_a = UdpServiceProbe(
            service="fake_a",
            default_ports=(8888,),
            payloads=[b"\x01"],
            validator=lambda resp: False,  # always reject
        )
        probe_b = UdpServiceProbe(
            service="fake_b",
            default_ports=(8888,),
            payloads=[b"\x02"],
            validator=lambda resp: True,  # always accept
        )

        def sender(host, port, payload, timeout):
            if payload == b"\x01":
                calls["a"] += 1
                return b"\xff"
            if payload == b"\x02":
                calls["b"] += 1
                return b"\xfe"
            return None

        report = classify_udp_services(
            _target(),
            [8888],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
            probes=[probe_a, probe_b],
        )

        self.assertEqual(len(report.classified), 1)
        self.assertEqual(report.classified[0].service, "fake_b")
        self.assertEqual(calls["a"], 1)
        self.assertEqual(calls["b"], 1)

    def test_service_map_multiple_ports(self) -> None:
        """service_map groups ports by service name correctly."""
        dns_resp = _make_dns_response()

        def sender(host, port, payload, timeout):
            if port in (53, 5353):
                return dns_resp
            return None

        report = classify_udp_services(
            _target(),
            [53, 5353, 9999],
            config=UdpClassificationConfig(retries=1, max_workers=4),
            sender=sender,
        )

        dns_ports = report.service_map.get("dns", [])
        # 53 is default DNS port; 5353 is mDNS default which also uses dns validator
        # At least port 53 should be classified as dns
        self.assertIn(53, dns_ports)
        self.assertIn(9999, report.unclassified)

    def test_empty_ports_list(self) -> None:
        """Empty candidate list returns empty report."""
        def sender(host, port, payload, timeout):
            return None

        report = classify_udp_services(
            _target(),
            [],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
        )

        self.assertEqual(report.classified, [])
        self.assertEqual(report.unclassified, [])
        self.assertEqual(report.service_map, {})

    def test_exhaustive_mode_tries_all_probes(self) -> None:
        """In exhaustive mode, even non-default probes are tried on any port."""
        ntp_resp = _make_ntp_response()

        def sender(host, port, payload, timeout):
            # Only respond to NTP payload (48 bytes, first byte 0x23)
            if len(payload) == 48 and payload[0] == 0x23:
                return ntp_resp
            return None

        # Port 9999 is not in NTP's default_ports, but exhaustive=True
        # will try NTP probe on it anyway.
        report = classify_udp_services(
            _target(),
            [9999],
            config=UdpClassificationConfig(retries=1, max_workers=1, exhaustive=True),
            sender=sender,
        )

        self.assertEqual(len(report.classified), 1)
        self.assertEqual(report.classified[0].service, "ntp")
        self.assertEqual(report.classified[0].port, 9999)

    def test_on_progress_callback(self) -> None:
        """on_progress fires during classification."""
        msgs: List[str] = []

        def sender(host, port, payload, timeout):
            return None

        # 200 ports to trigger progress at 100-port intervals
        classify_udp_services(
            _target(),
            range(1, 201),
            config=UdpClassificationConfig(retries=1, max_workers=20),
            sender=sender,
            on_progress=lambda m: msgs.append(m),
        )

        self.assertTrue(len(msgs) >= 1)

    def test_multiple_services_classified(self) -> None:
        """Multiple ports are each classified to the correct service."""
        dns_resp = _make_dns_response()
        ntp_resp = _make_ntp_response()
        snmp_resp = _make_snmp_response()

        def sender(host, port, payload, timeout):
            if port == 53:
                return dns_resp
            if port == 123:
                return ntp_resp
            if port == 161:
                return snmp_resp
            return None

        report = classify_udp_services(
            _target(),
            [53, 123, 161, 9999],
            config=UdpClassificationConfig(retries=1, max_workers=4),
            sender=sender,
        )

        services = {c.port: c.service for c in report.classified}
        self.assertEqual(services[53], "dns")
        self.assertEqual(services[123], "ntp")
        self.assertEqual(services[161], "snmp")
        self.assertEqual(report.unclassified, [9999])

    def test_sorted_output(self) -> None:
        """Classified and unclassified lists are sorted by port number."""
        def sender(host, port, payload, timeout):
            return None

        report = classify_udp_services(
            _target(),
            [500, 100, 300, 200, 400],
            config=UdpClassificationConfig(retries=1, max_workers=4),
            sender=sender,
        )

        self.assertEqual(report.unclassified, sorted(report.unclassified))

    def test_response_hex_stored(self) -> None:
        """response_hex field contains the hex representation of the response."""
        dns_resp = _make_dns_response()

        def sender(host, port, payload, timeout):
            return dns_resp

        report = classify_udp_services(
            _target(),
            [53],
            config=UdpClassificationConfig(retries=1, max_workers=1),
            sender=sender,
        )

        self.assertEqual(len(report.classified), 1)
        self.assertEqual(report.classified[0].response_hex, dns_resp.hex())

    def test_probes_constant_has_expected_services(self) -> None:
        """UDP_SERVICE_PROBES includes all expected protocol probes."""
        services = {p.service for p in UDP_SERVICE_PROBES}
        expected = {
            "dns", "snmp", "ntp", "ike", "openvpn", "wireguard",
            "quic", "syslog", "tftp", "mdns", "netbios-ns", "dhcp", "rip",
        }
        self.assertEqual(services, expected)


if __name__ == "__main__":
    unittest.main()
