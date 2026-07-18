import ipaddress
import unittest
from unittest.mock import patch

from discovery_module.starttls_analysis import (
    StarttlsAnalysisConfig,
    StarttlsProbeResult,
    analyze_starttls_from_tcp_scan,
    analyze_starttls_services,
)
from discovery_module.target_parser import Target


class TestStarttlsAnalysis(unittest.TestCase):
    def test_starttls_services_filters_ports(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")
        calls = []

        def probe(host, port, config, service):
            calls.append((host, port, service))
            return StarttlsProbeResult(
                success=True,
                tls_version="TLSv1.2",
                cipher_name="TLS_AES_128_GCM_SHA256",
                cipher_bits=128,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                banner=None,
                error=None,
            )

        report = analyze_starttls_services(
            target,
            ports=[25, 80],
            config=StarttlsAnalysisConfig(max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].port, 25)
        self.assertEqual(calls[0][1], 25)

    def test_starttls_from_tcp_scan_filters_failures(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.2"), kind="ip", source="10.0.0.2")

        def probe(host, port, config, service):
            return StarttlsProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                banner=None,
                error="fail",
            )

        with patch("discovery_module.starttls_analysis.scan_tcp_ports") as mocked_scan:
            mocked_scan.return_value.open_ports = [25]
            mocked_scan.return_value.phantom_detected = False
            mocked_scan.return_value.phantom_details = None
            mocked_scan.return_value.closed_ports = []

            _, report = analyze_starttls_from_tcp_scan(
                target,
                analysis_config=StarttlsAnalysisConfig(require_starttls_handshake=True, max_workers=1),
                probe=probe,
            )

        self.assertEqual(len(report.results), 0)

    def test_starttls_from_tcp_scan_no_filter(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.3"), kind="ip", source="10.0.0.3")

        def probe(host, port, config, service):
            return StarttlsProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                banner=None,
                error="fail",
            )

        with patch("discovery_module.starttls_analysis.scan_tcp_ports") as mocked_scan:
            mocked_scan.return_value.open_ports = [25]
            mocked_scan.return_value.phantom_detected = False
            mocked_scan.return_value.phantom_details = None
            mocked_scan.return_value.closed_ports = []

            _, report = analyze_starttls_from_tcp_scan(
                target,
                analysis_config=StarttlsAnalysisConfig(require_starttls_handshake=False, max_workers=1),
                probe=probe,
            )

        self.assertEqual(len(report.results), 1)


if __name__ == "__main__":
    unittest.main()
