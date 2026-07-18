"""Tests for crypto_analysis.analyzer — end-to-end pipeline + DB persistence.

Uses an in-memory SQLite database seeded with realistic scan data.
Validates that the analyzer:
  1. Normalizes all services correctly into AlgorithmFinding objects.
  2. Persists results to crypto_analysis_run / crypto_algorithm_finding.
  3. Round-trips through list_crypto_findings.
"""

from __future__ import annotations

import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from discovery_module.db import Database, DatabaseConfig
from crypto_analysis.analyzer import (
    AlgorithmFinding,
    AnalysisRun,
    CryptoAnalyzer,
)
from crypto_analysis.kb_lookup import KnowledgeBase, severity_value

# ── Path to real KB ───────────────────────────────────────────────────────────
KB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "knowledge_base_0.json")

# ── Mini KB for isolated tests ────────────────────────────────────────────────
MINI_KB_RAW = [
    {"type": "symmetric", "name": "AES-256", "status": "low"},
    {"type": "symmetric", "name": "AES-128", "status": "low"},
    {"type": "symmetric", "name": "AES-GCM-256", "status": "low"},
    {"type": "symmetric", "name": "AES-GCM-128", "status": "low"},
    {"type": "symmetric", "name": "ChaCha20-Poly1305", "status": "low"},
    {"type": "symmetric", "name": "3DES (Triple DES)", "status": "high"},
    {"type": "symmetric", "name": "RC4", "status": "critical"},
    {"type": "hash", "name": "SHA-256", "status": "low"},
    {"type": "hash", "name": "SHA-384", "status": "low"},
    {"type": "hash", "name": "SHA-512", "status": "low"},
    {"type": "hash", "name": "SHA-1", "status": "high"},
    {"type": "hash", "name": "MD5", "status": "critical"},
    {"type": "MAC", "name": "HMAC-SHA2-256-ETM", "status": "low"},
    {"type": "MAC", "name": "HMAC-SHA2-512-ETM", "status": "low"},
    {"type": "MAC", "name": "HMAC-SHA1", "status": "medium"},
    {"type": "asymmetric", "name": "X25519", "status": "medium"},
    {"type": "asymmetric", "name": "Ed25519", "status": "medium"},
    {"type": "asymmetric", "name": "ECDH-P256", "status": "medium"},
    {"type": "asymmetric", "name": "ECDH-P384", "status": "medium"},
    {"type": "asymmetric", "name": "ECDSA-P256", "status": "medium"},
    {"type": "asymmetric", "name": "RSA-2048", "status": "medium"},
    {"type": "asymmetric", "name": "RSA-4096", "status": "medium"},
    {"type": "asymmetric", "name": "DH-2048", "status": "medium"},
    {"type": "asymmetric", "name": "DH-4096", "status": "medium"},
    {"type": "digital_signature", "name": "rsa-sha2-512", "status": "low"},
    {"type": "protocol", "name": "TLSv1.2", "status": "medium"},
    {"type": "protocol", "name": "TLSv1.3", "status": "low"},
    {"type": "protocol", "name": "SSHv2", "status": "low"},
    {"type": "protocol", "name": "IKEv2", "status": "low"},
    {"type": "protocol", "name": "QUICv1", "status": "low"},
    {"type": "protocol", "name": "QUICv2", "status": "low"},
    {"type": "mode_of_operation", "name": "GCM", "status": "low"},
    {"type": "mode_of_operation", "name": "CBC", "status": "medium"},
    {"type": "mode_of_operation", "name": "CTR", "status": "low"},
    {"type": "configuration", "name": "no_encryption", "status": "critical"},
    {"type": "protocol", "name": "WireGuard", "status": "low"},
]


def _make_db() -> Database:
    """Return a fresh in-memory SQLite DB with schema created."""
    db = Database(DatabaseConfig(sqlite_path=":memory:", retry_attempts=1, retry_backoff=0))
    db.ensure_schema()
    return db


def _make_analyzer(db: Database) -> CryptoAnalyzer:
    """Create analyzer with mini KB."""
    kb = KnowledgeBase.from_raw(MINI_KB_RAW)
    return CryptoAnalyzer(db=db, kb=kb)


def _seed_ssh_scan(db: Database) -> dict:
    """Seed a scan with one host and one SSH service."""
    scan_id = db.create_scan(target_input="10.0.0.0/24")
    host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname="fw.local", alive=True)
    port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=22, status="open", response_ms=5.0)
    db.insert_ssh_analysis(
        scan_id=scan_id, host_id=host_id, port_id=port_id,
        success=True, banner="SSH-2.0-OpenSSH_8.9p1",
        host_key_type="ssh-ed25519", host_key_fingerprint="SHA256:abc",
        raw_host_key=None,
        kex_algorithms=["curve25519-sha256", "diffie-hellman-group16-sha512"],
        host_key_algorithms=["ssh-ed25519", "rsa-sha2-512"],
        ciphers_c2s=["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"],
        ciphers_s2c=["aes256-gcm@openssh.com"],
        macs_c2s=["hmac-sha2-256-etm@openssh.com"],
        macs_s2c=["hmac-sha2-256-etm@openssh.com"],
        compression_c2s=["none"], compression_s2c=["none"],
        error=None,
    )
    return {"scan_id": scan_id, "host_id": host_id, "port_id": port_id}


def _seed_tls_scan(db: Database) -> dict:
    """Seed a scan with one host and one TLS service."""
    scan_id = db.create_scan(target_input="10.0.1.0/24")
    host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.1.5", hostname="web.local", alive=True)
    port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=443, status="open", response_ms=10.0)
    db.insert_tls_analysis(
        scan_id=scan_id, host_id=host_id, port_id=port_id,
        success=True, tls_version="TLSv1.3",
        cipher_name="TLS_AES_256_GCM_SHA384", cipher_bits=256,
        alpn="h2", sni="web.local",
        cert_pem="---CERT---", cert_sha256="aabb",
        error=None,
    )
    return {"scan_id": scan_id, "host_id": host_id, "port_id": port_id}


def _seed_full_scan(db: Database) -> dict:
    """Seed a realistic scan with all service types."""
    scan_id = db.create_scan(target_input="192.168.0.0/24")
    host_id = db.upsert_host(scan_id=scan_id, ip_address="192.168.0.10", hostname="multi.local", alive=True)

    # SSH on 22
    p_ssh = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=22, status="open", response_ms=5.0)
    db.insert_ssh_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_ssh,
        success=True, banner="SSH-2.0-OpenSSH_9.0",
        host_key_type="ssh-ed25519", host_key_fingerprint="SHA256:xyz",
        raw_host_key=None,
        kex_algorithms=["curve25519-sha256"],
        host_key_algorithms=["ssh-ed25519"],
        ciphers_c2s=["aes256-gcm@openssh.com"],
        ciphers_s2c=["aes256-gcm@openssh.com"],
        macs_c2s=["hmac-sha2-256-etm@openssh.com"],
        macs_s2c=["hmac-sha2-256-etm@openssh.com"],
        compression_c2s=["none"], compression_s2c=["none"],
        error=None,
    )

    # TLS on 443
    p_tls = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=443, status="open", response_ms=10.0)
    db.insert_tls_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_tls,
        success=True, tls_version="TLSv1.2",
        cipher_name="ECDHE-RSA-AES256-GCM-SHA384", cipher_bits=256,
        alpn="h2", sni="multi.local",
        cert_pem="---CERT---", cert_sha256="aabb",
        error=None,
    )

    # STARTTLS on 25 (SMTP)
    p_smtp = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=25, status="open", response_ms=20.0)
    db.insert_starttls_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_smtp,
        service="smtp", success=True, tls_version="TLSv1.2",
        cipher_name="ECDHE-RSA-AES256-GCM-SHA384", cipher_bits=256,
        alpn=None, sni="mail.local",
        cert_pem="---CERT---", cert_sha256="ccdd",
        error=None,
    )

    # DB crypto on 5432 (PostgreSQL with TLS)
    p_pg = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=5432, status="open", response_ms=8.0)
    db.insert_db_crypto_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_pg,
        service="postgresql", success=True,
        supports_tls=True, tls_version="TLSv1.3",
        cipher_name="TLS_AES_128_GCM_SHA256", cipher_bits=128,
        alpn=None, sni="db.local",
        cert_pem="---CERT---", cert_sha256="eeff",
        error=None,
    )

    # VPN on 500/UDP (IKEv2)
    p_vpn = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="udp", port=500, status="open", response_ms=30.0)
    db.insert_vpn_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_vpn,
        service="ike", protocol="udp", success=True,
        response_hex="deadbeef",
        metadata={"ike_version": "IKEv2"},
        error=None,
    )

    # QUIC on 443/UDP
    p_quic = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="udp", port=443, status="open", response_ms=15.0)
    db.insert_quic_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_quic,
        success=True, versions=["0x00000001", "0x6b3343cf"],
        response_hex="abcdef", error=None,
    )

    # MQTT on 1883 (plaintext!)
    p_mqtt = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=1883, status="open", response_ms=18.0)
    db.insert_mqtt_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_mqtt,
        service="mqtt", success=True,
        tls_version=None, cipher_name=None, cipher_bits=None,
        cert_pem=None, cert_sha256=None,
        connack_code=0, response_hex=None,
        error=None,
    )

    # Other service on 6379 (Redis plaintext)
    p_redis = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=6379, status="open", response_ms=3.0)
    db.insert_other_service(
        scan_id=scan_id, host_id=host_id, port_id=p_redis,
        service="redis", protocol="tcp", success=True,
        tls_version=None, cipher_name=None, cipher_bits=None,
        cert_pem=None, cert_sha256=None,
        response_hex="2b504f4e47",
        metadata={"plaintext": True},
        error=None,
    )

    # Certificate on 443
    db.insert_certificate_analysis(
        scan_id=scan_id, host_id=host_id, port_id=p_tls,
        service="https", protocol="tcp", source="tls",
        cert_pem="---CERT---", cert_sha256="aabb",
        subject="CN=multi.local", issuer="CN=Test CA",
        serial_number="01", not_before="2024-01-01T00:00:00Z",
        not_after="2025-01-01T00:00:00Z",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_type="RSA", public_key_bits=2048,
        san=["multi.local"], metadata={},
        is_self_signed=False, is_expired=False, days_to_expiry=200,
        error=None,
    )

    return {"scan_id": scan_id, "host_id": host_id}


# ══════════════════════════════════════════════════════════════════════════════
# Test classes
# ══════════════════════════════════════════════════════════════════════════════

class TestAnalyzerSSH(unittest.TestCase):
    """Analyzer on SSH-only scan."""

    def setUp(self) -> None:
        self.db = _make_db()
        self.ids = _seed_ssh_scan(self.db)
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(self.ids["scan_id"])

    def test_findings_not_empty(self) -> None:
        self.assertGreater(len(self.run.findings), 0)

    def test_all_findings_are_ssh(self) -> None:
        for f in self.run.findings:
            self.assertEqual(f.service_type, "ssh")

    def test_host_ip_resolved(self) -> None:
        for f in self.run.findings:
            self.assertEqual(f.ip_address, "10.0.0.1")

    def test_ssh_banner_detected(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("SSHv2", names)

    def test_kex_algorithms_normalized(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("X25519", names)
        self.assertIn("DH-4096", names)
        self.assertIn("SHA-256", names)
        self.assertIn("SHA-512", names)

    def test_host_key_algorithms_normalized(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("Ed25519", names)
        self.assertIn("rsa-sha2-512", names)

    def test_ciphers_normalized(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("AES-GCM-256", names)
        self.assertIn("ChaCha20-Poly1305", names)

    def test_macs_normalized(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("HMAC-SHA2-256-ETM", names)

    def test_kb_status_present(self) -> None:
        """Every finding in KB should have a status."""
        for f in self.run.findings:
            if f.in_kb:
                self.assertIsNotNone(f.kb_status)
                self.assertIn(f.kb_status, ("low", "medium", "high", "critical"))


class TestAnalyzerTLS(unittest.TestCase):
    """Analyzer on TLS-only scan."""

    def setUp(self) -> None:
        self.db = _make_db()
        self.ids = _seed_tls_scan(self.db)
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(self.ids["scan_id"])

    def test_tls_version_normalized(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("TLSv1.3", names)

    def test_tls13_cipher_decomposed(self) -> None:
        names = {f.canonical_name for f in self.run.findings}
        self.assertIn("AES-GCM-256", names)
        self.assertIn("SHA-384", names)

    def test_all_findings_are_tls(self) -> None:
        for f in self.run.findings:
            self.assertEqual(f.service_type, "tls")


class TestAnalyzerFullScan(unittest.TestCase):
    """Analyzer on a scan with all service types."""

    def setUp(self) -> None:
        self.db = _make_db()
        self.ids = _seed_full_scan(self.db)
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(self.ids["scan_id"])

    def test_has_many_findings(self) -> None:
        self.assertGreater(len(self.run.findings), 10)

    def test_has_multiple_service_types(self) -> None:
        types = {f.service_type for f in self.run.findings}
        # We seeded ssh, tls, starttls, db_crypto, vpn, quic, mqtt, certificate
        self.assertIn("ssh", types)
        self.assertIn("tls", types)
        self.assertIn("starttls", types)
        self.assertIn("db_crypto", types)
        self.assertIn("vpn", types)
        self.assertIn("quic", types)
        self.assertIn("certificate", types)

    def test_mqtt_plaintext_detected(self) -> None:
        mqtt_findings = [f for f in self.run.findings if f.service_type == "mqtt"]
        names = {f.canonical_name for f in mqtt_findings}
        self.assertIn("no_encryption", names)

    def test_vpn_ikev2_detected(self) -> None:
        vpn_findings = [f for f in self.run.findings if f.service_type == "vpn"]
        names = {f.canonical_name for f in vpn_findings}
        self.assertIn("IKEv2", names)

    def test_vpn_port_preserved(self) -> None:
        """VPN findings should have a port_id, not None (Fix #10)."""
        vpn_findings = [f for f in self.run.findings if f.service_type == "vpn"]
        self.assertGreater(len(vpn_findings), 0)
        for f in vpn_findings:
            self.assertIsNotNone(
                f.port_id,
                f"VPN finding '{f.canonical_name}' has port_id=None",
            )

    def test_quic_versions_detected(self) -> None:
        quic_findings = [f for f in self.run.findings if f.service_type == "quic"]
        names = {f.canonical_name for f in quic_findings}
        self.assertIn("QUICv1", names)
        self.assertIn("QUICv2", names)

    def test_certificate_sig_and_key(self) -> None:
        cert_findings = [f for f in self.run.findings if f.service_type == "certificate"]
        names = {f.canonical_name for f in cert_findings}
        self.assertIn("SHA-256", names)
        self.assertIn("RSA-2048", names)

    def test_unique_algorithms_counted(self) -> None:
        self.assertGreater(self.run.unique_algorithms, 0)
        unique_names = {f.canonical_name for f in self.run.findings}
        self.assertEqual(self.run.unique_algorithms, len(unique_names))

    def test_worst_severity_correct(self) -> None:
        # MQTT plaintext → no_encryption → critice in mini KB
        self.assertEqual(self.run.worst_severity, "critical")


class TestAnalyzerEmptyScan(unittest.TestCase):
    """Analyzer on a scan with no analysis results."""

    def setUp(self) -> None:
        self.db = _make_db()
        scan_id = self.db.create_scan(target_input="10.99.0.0/24")
        self.scan_id = scan_id
        self.analyzer = _make_analyzer(self.db)

    def test_empty_findings(self) -> None:
        run = self.analyzer.analyze(self.scan_id)
        self.assertEqual(len(run.findings), 0)
        self.assertEqual(run.total_algorithms, 0)
        self.assertEqual(run.unique_algorithms, 0)
        self.assertEqual(run.worst_severity, "low")


class TestAnalyzerUnknownAlgorithm(unittest.TestCase):
    """Findings for algorithms not in the KB."""

    def setUp(self) -> None:
        self.db = _make_db()
        scan_id = self.db.create_scan(target_input="10.0.2.0/24")
        host_id = self.db.upsert_host(scan_id=scan_id, ip_address="10.0.2.1", hostname=None, alive=True)
        port_id = self.db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=22, status="open", response_ms=5.0)
        db = self.db
        db.insert_ssh_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            success=True, banner="SSH-2.0-Custom_1.0",
            host_key_type="ssh-ed25519", host_key_fingerprint="SHA256:unk",
            raw_host_key=None,
            kex_algorithms=["some-exotic-kex@vendor.com"],
            host_key_algorithms=["ssh-ed25519"],
            ciphers_c2s=["aes256-gcm@openssh.com"],
            ciphers_s2c=["aes256-gcm@openssh.com"],
            macs_c2s=["hmac-sha2-256-etm@openssh.com"],
            macs_s2c=["hmac-sha2-256-etm@openssh.com"],
            compression_c2s=["none"], compression_s2c=["none"],
            error=None,
        )
        self.scan_id = scan_id
        self.analyzer = _make_analyzer(self.db)

    def test_unknown_kex_in_findings(self) -> None:
        run = self.analyzer.analyze(self.scan_id)
        unknown_findings = [f for f in run.findings if f.canonical_name.startswith("_unknown")]
        self.assertGreater(len(unknown_findings), 0)

    def test_unknown_not_in_kb(self) -> None:
        run = self.analyzer.analyze(self.scan_id)
        for f in run.findings:
            if f.canonical_name.startswith("_unknown"):
                self.assertFalse(f.in_kb)
                self.assertIsNone(f.kb_status)
                self.assertIsNone(f.kb_type)


# ══════════════════════════════════════════════════════════════════════════════
# Persistence tests
# ══════════════════════════════════════════════════════════════════════════════

class TestPersistenceRoundTrip(unittest.TestCase):
    """Save an analysis run and read it back."""

    def setUp(self) -> None:
        self.db = _make_db()
        self.ids = _seed_ssh_scan(self.db)
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(self.ids["scan_id"])
        self.run_id = self.analyzer.save(self.run)

    def test_run_id_returned(self) -> None:
        self.assertIsNotNone(self.run_id)
        self.assertIsInstance(self.run_id, str)
        self.assertGreater(len(self.run_id), 0)

    def test_run_listed(self) -> None:
        runs = self.db.list_crypto_analysis_runs(self.ids["scan_id"])
        self.assertEqual(len(runs), 1)
        r = runs[0]
        self.assertEqual(r["id"], self.run_id)
        self.assertEqual(r["scan_id"], self.ids["scan_id"])
        self.assertEqual(r["total_algorithms"], self.run.total_algorithms)
        self.assertEqual(r["unique_algorithms"], self.run.unique_algorithms)
        self.assertEqual(r["worst_severity"], self.run.worst_severity)

    def test_findings_persisted(self) -> None:
        findings = self.db.list_crypto_findings(self.run_id)
        self.assertEqual(len(findings), len(self.run.findings))

    def test_finding_fields_match(self) -> None:
        findings = self.db.list_crypto_findings(self.run_id)
        db_names = {f["canonical_name"] for f in findings}
        mem_names = {f.canonical_name for f in self.run.findings}
        self.assertEqual(db_names, mem_names)

    def test_finding_kb_fields_preserved(self) -> None:
        findings = self.db.list_crypto_findings(self.run_id)
        for f in findings:
            if f["in_kb"]:
                self.assertIsNotNone(f["kb_status"])
                self.assertIn(f["kb_status"], ("low", "medium", "high", "critical"))

    def test_finding_host_ip_preserved(self) -> None:
        findings = self.db.list_crypto_findings(self.run_id)
        for f in findings:
            self.assertEqual(f["ip_address"], "10.0.0.1")

    def test_finding_service_type_preserved(self) -> None:
        findings = self.db.list_crypto_findings(self.run_id)
        types = {f["service_type"] for f in findings}
        self.assertEqual(types, {"ssh"})


class TestPersistenceFullScan(unittest.TestCase):
    """Persist a full multi-service scan."""

    def setUp(self) -> None:
        self.db = _make_db()
        self.ids = _seed_full_scan(self.db)
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(self.ids["scan_id"])
        self.run_id = self.analyzer.save(self.run)

    def test_all_findings_persisted(self) -> None:
        findings = self.db.list_crypto_findings(self.run_id)
        self.assertEqual(len(findings), len(self.run.findings))

    def test_filter_by_status_critical(self) -> None:
        critical = self.db.list_crypto_findings_by_status(self.run_id, "critical")
        mem_critical = [f for f in self.run.findings if f.kb_status == "critical"]
        self.assertEqual(len(critical), len(mem_critical))
        for f in critical:
            self.assertEqual(f["kb_status"], "critical")

    def test_filter_by_status_low(self) -> None:
        low = self.db.list_crypto_findings_by_status(self.run_id, "low")
        mem_low = [f for f in self.run.findings if f.kb_status == "low"]
        self.assertEqual(len(low), len(mem_low))

    def test_multiple_runs_for_same_scan(self) -> None:
        """Running analysis twice should create two separate runs."""
        run2 = self.analyzer.analyze(self.ids["scan_id"])
        run_id2 = self.analyzer.save(run2)
        self.assertNotEqual(self.run_id, run_id2)
        runs = self.db.list_crypto_analysis_runs(self.ids["scan_id"])
        self.assertEqual(len(runs), 2)


class TestPersistenceEmptyScan(unittest.TestCase):
    """Persist an empty analysis run."""

    def test_empty_run_persists(self) -> None:
        db = _make_db()
        scan_id = db.create_scan(target_input="10.99.0.0/24")
        analyzer = _make_analyzer(db)
        run = analyzer.analyze(scan_id)
        run_id = analyzer.save(run)

        runs = db.list_crypto_analysis_runs(scan_id)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["total_algorithms"], 0)

        findings = db.list_crypto_findings(run_id)
        self.assertEqual(len(findings), 0)


class TestSchemaCreation(unittest.TestCase):
    """Verify the new tables are created by ensure_schema."""

    def test_tables_exist(self) -> None:
        db = _make_db()
        cursor = db.conn.cursor()
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
            "('crypto_analysis_run', 'crypto_algorithm_finding')"
        )
        tables = {row[0] for row in cursor.fetchall()}
        cursor.close()
        self.assertIn("crypto_analysis_run", tables)
        self.assertIn("crypto_algorithm_finding", tables)


# ══════════════════════════════════════════════════════════════════════════════
# Tests with real KB (if available)
# ══════════════════════════════════════════════════════════════════════════════

class TestAnalyzerWithRealKB(unittest.TestCase):
    """Run analyzer with the real knowledge_base_0.json."""

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_full_scan_all_known_algorithms_in_kb(self) -> None:
        db = _make_db()
        _seed_full_scan(db)
        scan_id = db.list_crypto_analysis_runs.__func__  # just to get scan_id
        # Actually we need scan_id from _seed_full_scan
        db2 = _make_db()
        ids = _seed_full_scan(db2)
        analyzer = CryptoAnalyzer(db=db2, kb_path=KB_PATH)
        run = analyzer.analyze(ids["scan_id"])

        # All known canonical names should be in the real KB
        unknown_and_not_found = [
            f for f in run.findings
            if not f.in_kb and not f.canonical_name.startswith("_unknown")
        ]
        # If any canonical names from the normalizer are not in KB, that's a bug
        self.assertEqual(
            unknown_and_not_found, [],
            f"Canonical names not in real KB: {[f.canonical_name for f in unknown_and_not_found]}"
        )


if __name__ == "__main__":
    unittest.main()


# ══════════════════════════════════════════════════════════════════════════════
# Deduplication tests — ensure no (ip, port, service, algorithm) duplicates
# ══════════════════════════════════════════════════════════════════════════════

class TestTLSCipherSuiteDedup(unittest.TestCase):
    """Multiple TLS cipher suites on the same port must NOT produce
    duplicate findings for the same canonical algorithm.  For example
    TLSv1.2 should appear exactly once even if 27 cipher suites share it.
    """

    def setUp(self) -> None:
        self.db = _make_db()
        self.scan_id = self.db.create_scan(target_input="10.5.0.0/24")
        host_id = self.db.upsert_host(
            scan_id=self.scan_id, ip_address="10.5.0.1",
            hostname="tls-multi.local", alive=True,
        )
        self.host_id = host_id
        port_id = self.db.upsert_port(
            scan_id=self.scan_id, host_id=host_id,
            protocol="tcp", port=443, status="open", response_ms=10.0,
        )
        self.port_id = port_id

        # Insert three TLSv1.2 cipher suites that share many components:
        # All share: TLSv1.2, AES-256, SHA-384, ECDH-P256, RSA-Sign
        # Suite 1 only: AES-GCM-256
        # Suite 2 only: CBC
        # Suite 3: AES-128 instead of AES-256
        for cipher in (
            "ECDHE-RSA-AES256-GCM-SHA384",     # → TLSv1.2, AES-GCM-256, AES-256, SHA-384, ECDH-P256, RSA-Sign
            "ECDHE-RSA-AES256-SHA384",          # → TLSv1.2, AES-256, SHA-384, ECDH-P256, RSA-Sign, CBC
            "ECDHE-RSA-AES128-GCM-SHA256",      # → TLSv1.2, AES-GCM-128, AES-128, SHA-256, ECDH-P256, RSA-Sign
        ):
            self.db.insert_tls_analysis(
                scan_id=self.scan_id, host_id=host_id, port_id=port_id,
                success=True, tls_version="TLSv1.2",
                cipher_name=cipher, cipher_bits=256,
                alpn="h2", sni="tls-multi.local",
                cert_pem="---CERT---", cert_sha256="aabb",
                error=None,
            )

        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(self.scan_id)

    def test_no_duplicate_findings_on_same_port(self) -> None:
        """Each (service_type, canonical_name) must appear at most once."""
        seen: set = set()
        duplicates = []
        for f in self.run.findings:
            key = (f.ip_address, f.port_id, f.service_type, f.canonical_name)
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        self.assertEqual(duplicates, [], f"Duplicate findings: {duplicates}")

    def test_tlsv12_appears_exactly_once(self) -> None:
        tls_versions = [f for f in self.run.findings
                        if f.canonical_name == "TLSv1.2" and f.service_type == "tls"]
        self.assertEqual(len(tls_versions), 1,
                         f"TLSv1.2 should appear once, got {len(tls_versions)}")

    def test_ecdh_p256_appears_exactly_once(self) -> None:
        ecdh = [f for f in self.run.findings
                if f.canonical_name == "ECDH-P256" and f.service_type == "tls"]
        self.assertEqual(len(ecdh), 1,
                         f"ECDH-P256 should appear once, got {len(ecdh)}")

    def test_rsa_sign_appears_exactly_once(self) -> None:
        rsa = [f for f in self.run.findings
               if f.canonical_name == "RSA-Sign" and f.service_type == "tls"]
        self.assertEqual(len(rsa), 1,
                         f"RSA-Sign should appear once, got {len(rsa)}")

    def test_all_unique_algos_present(self) -> None:
        """All distinct algorithms from the 3 suites should be present."""
        names = {f.canonical_name for f in self.run.findings if f.service_type == "tls"}
        self.assertIn("TLSv1.2", names)
        self.assertIn("ECDH-P256", names)
        self.assertIn("AES-256", names)
        self.assertIn("AES-128", names)
        self.assertIn("AES-GCM-256", names)
        self.assertIn("AES-GCM-128", names)
        self.assertIn("SHA-384", names)
        self.assertIn("SHA-256", names)

    def test_total_equals_unique_per_port(self) -> None:
        """With one port, total findings == unique names (no dupes)."""
        tls_findings = [f for f in self.run.findings if f.service_type == "tls"]
        names = {f.canonical_name for f in tls_findings}
        self.assertEqual(len(tls_findings), len(names))


class TestSTARTTLSCipherSuiteDedup(unittest.TestCase):
    """Same dedup for STARTTLS (SMTP etc.)."""

    def setUp(self) -> None:
        self.db = _make_db()
        scan_id = self.db.create_scan(target_input="10.6.0.0/24")
        host_id = self.db.upsert_host(
            scan_id=scan_id, ip_address="10.6.0.1",
            hostname="smtp.local", alive=True,
        )
        port_id = self.db.upsert_port(
            scan_id=scan_id, host_id=host_id,
            protocol="tcp", port=587, status="open", response_ms=10.0,
        )
        for cipher in (
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES256-SHA384",
        ):
            self.db.insert_starttls_analysis(
                scan_id=scan_id, host_id=host_id, port_id=port_id,
                service="smtp", success=True, tls_version="TLSv1.2",
                cipher_name=cipher, cipher_bits=256,
                alpn=None, sni=None,
                cert_pem="---CERT---", cert_sha256="ccdd",
                error=None,
            )
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(scan_id)

    def test_no_duplicate_findings(self) -> None:
        seen: set = set()
        duplicates = []
        for f in self.run.findings:
            key = (f.ip_address, f.port_id, f.service_type, f.canonical_name)
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        self.assertEqual(duplicates, [], f"Duplicate findings: {duplicates}")

    def test_tlsv12_appears_once(self) -> None:
        tls_versions = [f for f in self.run.findings
                        if f.canonical_name == "TLSv1.2"]
        self.assertEqual(len(tls_versions), 1)


class TestMultiPortDedup(unittest.TestCase):
    """Same algorithm on different ports should NOT be deduplicated
    (only same algorithm on same port is a duplicate)."""

    def setUp(self) -> None:
        self.db = _make_db()
        scan_id = self.db.create_scan(target_input="10.7.0.0/24")
        host_id = self.db.upsert_host(
            scan_id=scan_id, ip_address="10.7.0.1",
            hostname="multi-port.local", alive=True,
        )
        # Two different ports, same cipher suite
        for port in (443, 8443):
            port_id = self.db.upsert_port(
                scan_id=scan_id, host_id=host_id,
                protocol="tcp", port=port, status="open", response_ms=10.0,
            )
            self.db.insert_tls_analysis(
                scan_id=scan_id, host_id=host_id, port_id=port_id,
                success=True, tls_version="TLSv1.2",
                cipher_name="ECDHE-RSA-AES256-GCM-SHA384", cipher_bits=256,
                alpn="h2", sni="multi-port.local",
                cert_pem="---CERT---", cert_sha256="aabb",
                error=None,
            )
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(scan_id)

    def test_same_algo_on_different_ports_not_deduped(self) -> None:
        """TLSv1.2 on port 443 AND TLSv1.2 on port 8443 → 2 findings."""
        tls12 = [f for f in self.run.findings if f.canonical_name == "TLSv1.2"]
        self.assertEqual(len(tls12), 2,
                         "Same algo on different ports must be kept as separate findings")

    def test_no_duplicates_per_port(self) -> None:
        seen: set = set()
        duplicates = []
        for f in self.run.findings:
            key = (f.ip_address, f.port_id, f.service_type, f.canonical_name)
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        self.assertEqual(duplicates, [])


class TestDBCryptoDedup(unittest.TestCase):
    """DB crypto (PostgreSQL/MySQL) with multiple cipher suites on same port."""

    def setUp(self) -> None:
        self.db = _make_db()
        scan_id = self.db.create_scan(target_input="10.8.0.0/24")
        host_id = self.db.upsert_host(
            scan_id=scan_id, ip_address="10.8.0.1",
            hostname="db.local", alive=True,
        )
        port_id = self.db.upsert_port(
            scan_id=scan_id, host_id=host_id,
            protocol="tcp", port=5432, status="open", response_ms=10.0,
        )
        for cipher in ("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"):
            self.db.insert_db_crypto_analysis(
                scan_id=scan_id, host_id=host_id, port_id=port_id,
                service="postgresql", success=True,
                supports_tls=True, tls_version="TLSv1.3",
                cipher_name=cipher, cipher_bits=256,
                alpn=None, sni=None,
                cert_pem="---CERT---", cert_sha256="eeff",
                error=None,
            )
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(scan_id)

    def test_no_duplicate_findings(self) -> None:
        seen: set = set()
        duplicates = []
        for f in self.run.findings:
            key = (f.ip_address, f.port_id, f.service_type, f.canonical_name)
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        self.assertEqual(duplicates, [], f"Duplicate findings: {duplicates}")

    def test_tlsv13_appears_once(self) -> None:
        tls13 = [f for f in self.run.findings if f.canonical_name == "TLSv1.3"]
        self.assertEqual(len(tls13), 1)


class TestMySQLErrPacketPlaintext(unittest.TestCase):
    """MySQL ERR packet (host not allowed) should produce no_encryption finding."""

    def setUp(self) -> None:
        self.db = _make_db()
        scan_id = self.db.create_scan(target_input="10.0.30.0/24")
        host_id = self.db.upsert_host(
            scan_id=scan_id, ip_address="10.0.30.5",
            hostname="db.local", alive=True,
        )
        port_id = self.db.upsert_port(
            scan_id=scan_id, host_id=host_id,
            protocol="tcp", port=3306, status="open", response_ms=5.0,
        )
        # MySQL ERR packet — host not allowed, TLS status unknown
        self.db.insert_db_crypto_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            service="mysql", success=False,
            supports_tls=None, tls_version=None,
            cipher_name=None, cipher_bits=None,
            alpn=None, sni=None,
            cert_pem=None, cert_sha256=None,
            error="mysql_error:1130:Host '10.0.30.5' is not allowed to connect to this MySQL server",
        )
        self.analyzer = _make_analyzer(self.db)
        self.run = self.analyzer.analyze(scan_id)

    def test_no_encryption_finding_created(self) -> None:
        """MySQL ERR packet → no_encryption finding (Fix #3)."""
        db_findings = [f for f in self.run.findings if f.service_type == "db_crypto"]
        names = {f.canonical_name for f in db_findings}
        self.assertIn("no_encryption", names)

    def test_finding_has_correct_ip(self) -> None:
        f = next(
            f for f in self.run.findings
            if f.service_type == "db_crypto" and f.canonical_name == "no_encryption"
        )
        self.assertEqual(f.ip_address, "10.0.30.5")


if __name__ == "__main__":
    unittest.main()
