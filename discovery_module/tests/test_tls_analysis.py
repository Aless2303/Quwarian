import ipaddress
import unittest
from unittest.mock import patch

from discovery_module.tls_analysis import (
    TlsAnalysisConfig,
    TlsProbeResult,
    analyze_tls_from_tcp_scan,
    analyze_tls_services,
    _enumerate_ciphers_for_port,
)
from discovery_module.target_parser import Target


class TestTlsAnalysis(unittest.TestCase):
    def test_tls_probe_injection(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")

        def probe(host, port, timeout, sni, verify_cert, allow_legacy_tls):
            return TlsProbeResult(
                success=True,
                tls_version="TLSv1.3",
                cipher_name="TLS_AES_128_GCM_SHA256",
                cipher_bits=128,
                alpn="h2",
                cert_pem="CERT",
                cert_sha256="deadbeef",
                error=None,
            )

        report = analyze_tls_services(
            target,
            ports=[443],
            config=TlsAnalysisConfig(timeout_seconds=1.0, max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertTrue(report.results[0].success)
        self.assertEqual(report.results[0].tls_version, "TLSv1.3")

    def test_tls_from_tcp_scan(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.2"), kind="ip", source="10.0.0.2")

        def fake_connector(host, port, timeout):
            """Simulate port 443 open, everything else closed."""
            return port == 443

        def probe(host, port, timeout, sni, verify_cert, allow_legacy_tls):
            return TlsProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                error="no tls",
            )

        scan_report, tls_report = analyze_tls_from_tcp_scan(
            target,
            analysis_config=TlsAnalysisConfig(timeout_seconds=1.0, max_workers=1, require_tls_handshake=False),
            connector=fake_connector,
            probe=probe,
        )

        self.assertGreaterEqual(len(scan_report.scanned_ports), 1)
        self.assertEqual(len(tls_report.results), len(scan_report.open_ports))

    def test_tls_probe_uses_host_sni_for_ip(self) -> None:
        class DummySocket:
            def settimeout(self, value):
                return None

            def close(self):
                return None

        class DummyTlsSocket:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def settimeout(self, value):
                return None

            def do_handshake(self):
                return None

            def version(self):
                return "TLSv1.2"

            def cipher(self):
                return ("TLS_AES_128_GCM_SHA256", "TLSv1.2", 128)

            def selected_alpn_protocol(self):
                return None

            def getpeercert(self, binary_form=True):
                return b"cert"

        captured = {}

        def fake_create_connection(addr, timeout):
            return DummySocket()

        def fake_wrap_socket(sock, server_hostname=None, do_handshake_on_connect=False):
            captured["server_hostname"] = server_hostname
            return DummyTlsSocket()

        with patch("discovery_module.tls_analysis.socket.create_connection", fake_create_connection), patch(
            "discovery_module.tls_analysis.ssl._create_unverified_context"
        ) as mocked_context:
            mocked_context.return_value.wrap_socket = fake_wrap_socket
            report = analyze_tls_services(
                target=Target(value=ipaddress.IPv4Address("10.0.0.3"), kind="ip", source="10.0.0.3"),
                ports=[443],
                config=TlsAnalysisConfig(timeout_seconds=1.0, max_workers=1),
            )
        self.assertEqual(captured.get("server_hostname"), "10.0.0.3")
        self.assertTrue(report.results[0].success)


class TestTlsEnumeration(unittest.TestCase):
    """Tests for TLS cipher enumeration."""

    def test_enumerate_disabled_single_result(self) -> None:
        """With enumerate_ciphers=False, only one result per port."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")

        def probe(host, port, timeout, sni, verify_cert, allow_legacy_tls):
            return TlsProbeResult(
                success=True, tls_version="TLSv1.2",
                cipher_name="ECDHE-RSA-AES256-GCM-SHA384", cipher_bits=256,
                alpn=None, cert_pem="PEM", cert_sha256="abc", error=None,
            )

        config = TlsAnalysisConfig(
            timeout_seconds=1.0, max_workers=1,
            enumerate_ciphers=False,
        )
        report = analyze_tls_services(target, ports=[443], config=config, probe=probe)
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].cipher_name, "ECDHE-RSA-AES256-GCM-SHA384")

    def test_enumerate_with_failed_port_keeps_failure(self) -> None:
        """If initial probe fails, enumeration is skipped and failure kept."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")

        def probe(host, port, timeout, sni, verify_cert, allow_legacy_tls):
            return TlsProbeResult(
                success=False, tls_version=None,
                cipher_name=None, cipher_bits=None,
                alpn=None, cert_pem=None, cert_sha256=None,
                error="connection_refused",
            )

        config = TlsAnalysisConfig(
            timeout_seconds=1.0, max_workers=1,
            enumerate_ciphers=True,
        )
        # Patch openssl calls so enumeration does nothing
        with patch("discovery_module.tls_analysis._openssl_single_cipher_probe", return_value=None):
            report = analyze_tls_services(target, ports=[443], config=config, probe=probe)
        self.assertEqual(len(report.results), 1)
        self.assertFalse(report.results[0].success)
        self.assertEqual(report.results[0].error, "connection_refused")

    def test_enumerate_discovers_multiple_ciphers(self) -> None:
        """Mock _openssl_single_cipher_probe to return different ciphers per call."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")

        # Initial probe returns TLSv1.2 best cipher
        def probe(host, port, timeout, sni, verify_cert, allow_legacy_tls):
            return TlsProbeResult(
                success=True, tls_version="TLSv1.2",
                cipher_name="ECDHE-RSA-AES256-GCM-SHA384", cipher_bits=256,
                alpn=None, cert_pem="PEM", cert_sha256="abc", error=None,
            )

        # Build a mock for _openssl_single_cipher_probe that returns different
        # ciphers depending on the cipher_string/version_flags
        call_count = {"tls12": 0, "tls11": 0, "tls1": 0, "tls13": 0}
        tls12_ciphers = [
            ("ECDHE-RSA-AES256-GCM-SHA384", 256),
            ("ECDHE-RSA-AES128-GCM-SHA256", 128),
            ("AES256-SHA", 256),
        ]

        def fake_cipher_probe(host, port, timeout, sni, version_flags, cipher_string, is_tls13):
            if is_tls13:
                idx = call_count["tls13"]
                call_count["tls13"] += 1
                if idx == 0:
                    return TlsProbeResult(
                        success=True, tls_version="TLSv1.3",
                        cipher_name="TLS_AES_256_GCM_SHA384", cipher_bits=256,
                        alpn=None, cert_pem=None, cert_sha256=None, error=None,
                    )
                return None

            if "-tls1_2" in version_flags:
                idx = call_count["tls12"]
                call_count["tls12"] += 1
                if idx < len(tls12_ciphers):
                    name, bits = tls12_ciphers[idx]
                    return TlsProbeResult(
                        success=True, tls_version="TLSv1.2",
                        cipher_name=name, cipher_bits=bits,
                        alpn=None, cert_pem=None, cert_sha256=None, error=None,
                    )
                return None
            # TLS 1.0, 1.1 — not supported by this server
            return None

        config = TlsAnalysisConfig(
            timeout_seconds=1.0, max_workers=1,
            enumerate_ciphers=True,
        )
        with patch("discovery_module.tls_analysis._openssl_single_cipher_probe", side_effect=fake_cipher_probe), \
             patch("discovery_module.tls_analysis._get_openssl_ciphers", return_value=["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]):
            report = analyze_tls_services(target, ports=[443], config=config, probe=probe)

        # Should have: initial (TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384) + 2 more TLS1.2 + 1 TLS1.3
        cipher_names = [r.cipher_name for r in report.results if r.success]
        self.assertIn("ECDHE-RSA-AES256-GCM-SHA384", cipher_names)
        self.assertIn("ECDHE-RSA-AES128-GCM-SHA256", cipher_names)
        self.assertIn("AES256-SHA", cipher_names)
        self.assertIn("TLS_AES_256_GCM_SHA384", cipher_names)
        self.assertGreaterEqual(len(cipher_names), 4)

    def test_enumerate_ciphers_for_port_no_initial(self) -> None:
        """_enumerate_ciphers_for_port works even without an initial result."""
        config = TlsAnalysisConfig(timeout_seconds=1.0, enumerate_ciphers=True)

        call_count = [0]

        def fake_cipher_probe(host, port, timeout, sni, version_flags, cipher_string, is_tls13):
            call_count[0] += 1
            if call_count[0] == 1 and not is_tls13:
                return TlsProbeResult(
                    success=True, tls_version="TLSv1.2",
                    cipher_name="AES128-SHA", cipher_bits=128,
                    alpn=None, cert_pem=None, cert_sha256=None, error=None,
                )
            return None

        with patch("discovery_module.tls_analysis._openssl_single_cipher_probe", side_effect=fake_cipher_probe), \
             patch("discovery_module.tls_analysis._get_openssl_ciphers", return_value=[]):
            results = _enumerate_ciphers_for_port("10.0.0.1", 443, config, None)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].cipher_name, "AES128-SHA")


if __name__ == "__main__":
    unittest.main()
