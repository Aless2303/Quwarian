import ipaddress
import unittest
from unittest.mock import patch

from discovery_module.db_crypto_analysis import (
    DatabaseCryptoAnalysisConfig,
    DatabaseCryptoProbeResult,
    analyze_db_crypto_from_tcp_scan,
    analyze_db_crypto_services,
)
from discovery_module.target_parser import Target


class TestDatabaseCryptoAnalysis(unittest.TestCase):
    def test_db_crypto_services_filters_ports(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")
        calls = []

        def probe(host, port, config, service):
            calls.append((host, port, service))
            return DatabaseCryptoProbeResult(
                success=True,
                supports_tls=True,
                tls_version="TLSv1.2",
                cipher_name="TLS_AES_128_GCM_SHA256",
                cipher_bits=128,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=None,
                banner=None,
                error=None,
            )

        report = analyze_db_crypto_services(
            target,
            ports=[5432, 80],
            config=DatabaseCryptoAnalysisConfig(max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].port, 5432)
        self.assertEqual(calls[0][1], 5432)

    def test_db_crypto_prefilter_keeps_no_tls(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.2"), kind="ip", source="10.0.0.2")

        def probe(host, port, config, service):
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=None,
                banner="+PONG",
                error="tls_not_supported",
            )

        report = analyze_db_crypto_services(
            target,
            ports=[6379],
            config=DatabaseCryptoAnalysisConfig(max_workers=1, require_tls_handshake=True),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].supports_tls, False)

    def test_db_crypto_prefilter_drops_failed_tls(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.3"), kind="ip", source="10.0.0.3")

        def probe(host, port, config, service):
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=True,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=None,
                banner=None,
                error="handshake_failed",
            )

        report = analyze_db_crypto_services(
            target,
            ports=[5432],
            config=DatabaseCryptoAnalysisConfig(max_workers=1, require_tls_handshake=True),
            probe=probe,
        )

        self.assertEqual(len(report.results), 0)

    def test_db_crypto_from_tcp_scan(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.4"), kind="ip", source="10.0.0.4")

        def probe(host, port, config, service):
            return DatabaseCryptoProbeResult(
                success=True,
                supports_tls=True,
                tls_version="TLSv1.3",
                cipher_name="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=None,
                banner=None,
                error=None,
            )

        with patch("discovery_module.db_crypto_analysis.scan_tcp_ports") as mocked_scan:
            mocked_scan.return_value.open_ports = [5432]
            mocked_scan.return_value.phantom_detected = False
            mocked_scan.return_value.phantom_details = None
            mocked_scan.return_value.closed_ports = []

            _, report = analyze_db_crypto_from_tcp_scan(
                target,
                analysis_config=DatabaseCryptoAnalysisConfig(max_workers=1),
                probe=probe,
            )

        self.assertEqual(len(report.results), 1)


if __name__ == "__main__":
    unittest.main()
