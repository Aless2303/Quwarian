import ipaddress
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from discovery_module.certificate_analysis import (
    CertificateSource,
    analyze_certificates,
    collect_certificate_sources,
)
from discovery_module.target_parser import Target


class TestCertificateAnalysis(unittest.TestCase):
    def test_parse_certificate(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "RO"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Quwarian"),
                x509.NameAttribute(NameOID.COMMON_NAME, "example.local"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=30))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.local")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        pem = cert.public_bytes(Encoding.PEM).decode("utf-8")

        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")
        sources = [
            CertificateSource(
                target=target,
                port=443,
                protocol="tcp",
                service="https",
                source="tls_analysis",
                cert_pem=pem,
            )
        ]
        report = analyze_certificates(sources)
        self.assertEqual(len(report.results), 1)
        result = report.results[0]
        self.assertEqual(result.public_key_type, "RSA")
        self.assertFalse(result.is_expired)
        self.assertIn("example.local", result.san)
        self.assertIn("key_usage", result.metadata)
        self.assertIn("extended_key_usage", result.metadata)
        self.assertIn("is_ca", result.metadata)


class TestCollectCertificateSourcesDedup(unittest.TestCase):
    """Ensure collect_certificate_sources deduplicates by (port, cert_pem)."""

    def _make_target(self) -> Target:
        return Target(
            value=ipaddress.IPv4Address("10.0.0.1"),
            kind="ip",
            source="10.0.0.1",
        )

    def _make_pem(self) -> str:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "test.local")]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(Encoding.PEM).decode("utf-8")

    def _make_tls_result(self, port: int, cert_pem: str):
        """Minimal stub with .port and .cert_pem attributes."""
        from types import SimpleNamespace
        return SimpleNamespace(port=port, cert_pem=cert_pem)

    def test_duplicate_tls_results_produce_one_source(self) -> None:
        """39 TLS results for same port/cert → 1 CertificateSource."""
        pem = self._make_pem()
        tls_results = [self._make_tls_result(443, pem) for _ in range(39)]
        sources = collect_certificate_sources(
            self._make_target(),
            tls_results=tls_results,
            starttls_results=[],
            db_crypto_results=[],
            mqtt_results=[],
            other_results=[],
        )
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0].port, 443)

    def test_different_ports_not_deduped(self) -> None:
        """Same cert on different ports → separate sources."""
        pem = self._make_pem()
        tls_results = [
            self._make_tls_result(443, pem),
            self._make_tls_result(8443, pem),
        ]
        sources = collect_certificate_sources(
            self._make_target(),
            tls_results=tls_results,
            starttls_results=[],
            db_crypto_results=[],
            mqtt_results=[],
            other_results=[],
        )
        self.assertEqual(len(sources), 2)

    def test_different_certs_same_port(self) -> None:
        """Different certs on same port → separate sources."""
        pem1 = self._make_pem()
        pem2 = self._make_pem()  # different key → different cert
        tls_results = [
            self._make_tls_result(443, pem1),
            self._make_tls_result(443, pem2),
        ]
        sources = collect_certificate_sources(
            self._make_target(),
            tls_results=tls_results,
            starttls_results=[],
            db_crypto_results=[],
            mqtt_results=[],
            other_results=[],
        )
        self.assertEqual(len(sources), 2)

    def test_cross_module_dedup_does_not_interfere(self) -> None:
        """Same port+cert from TLS and STARTTLS → 2 sources (different source labels)."""
        pem = self._make_pem()
        tls_results = [self._make_tls_result(443, pem)]
        starttls_results = [
            type("R", (), {"port": 443, "cert_pem": pem, "service": "smtp"})()
        ]
        sources = collect_certificate_sources(
            self._make_target(),
            tls_results=tls_results,
            starttls_results=starttls_results,
            db_crypto_results=[],
            mqtt_results=[],
            other_results=[],
        )
        # tls_analysis and starttls_analysis have different source labels
        self.assertEqual(len(sources), 2)

    def test_pem_formatting_difference_still_deduped(self) -> None:
        """Same cert with different PEM whitespace → 1 source (sha256 dedup)."""
        pem = self._make_pem()
        # Add a trailing newline — simulates openssl vs python ssl formatting
        pem_variant = pem.rstrip("\n") + "\n\n"
        tls_results = [
            self._make_tls_result(443, pem),
            self._make_tls_result(443, pem_variant),
        ]
        sources = collect_certificate_sources(
            self._make_target(),
            tls_results=tls_results,
            starttls_results=[],
            db_crypto_results=[],
            mqtt_results=[],
            other_results=[],
        )
        self.assertEqual(len(sources), 1)


if __name__ == "__main__":
    unittest.main()
