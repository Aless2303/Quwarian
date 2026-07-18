import ipaddress
import struct
import unittest
from unittest.mock import patch

from discovery_module.other_services_analysis import (
    OtherServicesConfig,
    OtherServiceProbeResult,
    _snmp_get_payload,
    analyze_other_services,
    analyze_other_services_from_scans,
)
from discovery_module.target_parser import Target


class TestOtherServicesAnalysis(unittest.TestCase):
    def test_other_services_filters_ports(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.20"), kind="ip", source="10.0.0.20")
        calls = []

        def probe(host, port, config, service, protocol):
            calls.append((host, port, service, protocol))
            return OtherServiceProbeResult(
                success=True,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                cert_pem=None,
                cert_sha256=None,
                response_hex="deadbeef",
                metadata={},
                error=None,
            )

        report = analyze_other_services(
            target,
            ports=[("udp", 53), ("tcp", 9999)],
            config=OtherServicesConfig(max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].service, "dns")
        self.assertEqual(calls[0][1], 53)

    def test_other_services_from_scan(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.21"), kind="ip", source="10.0.0.21")

        def probe(host, port, config, service, protocol):
            return OtherServiceProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                cert_pem=None,
                cert_sha256=None,
                response_hex=None,
                metadata={},
                error="no_response",
            )

        with patch("discovery_module.other_services_analysis.scan_tcp_ports") as mocked_scan:
            mocked_scan.return_value.open_ports = [853, 3389]

            _, report = analyze_other_services_from_scans(
                target,
                config=OtherServicesConfig(max_workers=1),
                probe=probe,
            )

        ports = {(result.protocol, result.port) for result in report.results}
        self.assertIn(("udp", 53), ports)
        self.assertIn(("udp", 161), ports)
        self.assertIn(("tcp", 853), ports)
        self.assertIn(("tcp", 3389), ports)

    def test_extra_service_map_adds_ports(self) -> None:
        """extra_service_map allows nmap-routed ports to be probed."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.30"), kind="ip", source="10.0.0.30")
        calls = []

        def probe(host, port, config, service, protocol):
            calls.append((host, port, service, protocol))
            return OtherServiceProbeResult(
                success=True,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                cert_pem=None,
                cert_sha256=None,
                response_hex="deadbeef",
                metadata={},
                error=None,
            )

        # Port 13389 is RDP on non-standard port, routed by nmap
        report = analyze_other_services(
            target,
            ports=[("tcp", 13389), ("udp", 53)],
            config=OtherServicesConfig(max_workers=1),
            probe=probe,
            extra_service_map={("tcp", 13389): "rdp"},
        )

        services = {r.service for r in report.results}
        ports_set = {(r.protocol, r.port) for r in report.results}
        self.assertIn("rdp", services)
        self.assertIn(("tcp", 13389), ports_set)
        self.assertIn(("udp", 53), ports_set)
        self.assertEqual(len(report.results), 2)

    def test_extra_service_map_none(self) -> None:
        """extra_service_map=None uses only default service_map."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.31"), kind="ip", source="10.0.0.31")

        def probe(host, port, config, service, protocol):
            return OtherServiceProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                cert_pem=None,
                cert_sha256=None,
                response_hex=None,
                metadata={},
                error="no_response",
            )

        # TCP 9999 not in default map -> filtered out
        report = analyze_other_services(
            target,
            ports=[("tcp", 9999)],
            config=OtherServicesConfig(max_workers=1),
            probe=probe,
            extra_service_map=None,
        )
        self.assertEqual(len(report.results), 0)


class TestSnmpGetPayload(unittest.TestCase):
    def _parse_community(self, payload: bytes) -> str:
        """Extract the community string from a BER-encoded SNMP GET request."""
        # payload[0]=0x30 SEQUENCE, payload[1]=total_len
        # payload[2]=0x02 (version tag), payload[3]=0x01, payload[4]=version_value
        # payload[5]=0x04 (octet string tag), payload[6]=community_len, payload[7:]=community
        self.assertEqual(payload[0], 0x30, "Should start with SEQUENCE tag")
        self.assertEqual(payload[5], 0x04, "Community should be OCTET STRING")
        c_len = payload[6]
        return payload[7:7 + c_len].decode("utf-8")

    def test_default_community_is_public(self):
        payload = _snmp_get_payload()
        self.assertEqual(self._parse_community(payload), "public")

    def test_custom_community_string(self):
        payload = _snmp_get_payload("monitoring")
        self.assertEqual(self._parse_community(payload), "monitoring")

    def test_community_private(self):
        payload = _snmp_get_payload("private")
        self.assertEqual(self._parse_community(payload), "private")

    def test_community_long_string(self):
        payload = _snmp_get_payload("my_custom_community_string_2024")
        self.assertEqual(self._parse_community(payload), "my_custom_community_string_2024")

    def test_payload_is_valid_ber_sequence(self):
        payload = _snmp_get_payload("public")
        self.assertEqual(payload[0], 0x30)
        total_len = payload[1]
        self.assertEqual(len(payload), total_len + 2)

    def test_community_reflected_in_length(self):
        p_short = _snmp_get_payload("pub")
        p_long = _snmp_get_payload("monitoring_v2")
        self.assertGreater(len(p_long), len(p_short))

    def test_config_snmp_community_default(self):
        config = OtherServicesConfig()
        self.assertEqual(config.snmp_community, "public")

    def test_config_snmp_community_custom(self):
        config = OtherServicesConfig(snmp_community="private")
        self.assertEqual(config.snmp_community, "private")


if __name__ == "__main__":
    unittest.main()
