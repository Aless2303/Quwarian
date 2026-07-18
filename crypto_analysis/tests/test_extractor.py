"""Tests for crypto_analysis.extractor using an in-memory SQLite database.

Each test creates a fresh DB, populates it with realistic data, then
validates that ``extract_scan_crypto_data`` returns the expected structure.
"""

from __future__ import annotations

import sys
import os
import unittest

# Allow imports from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from discovery_module.db import Database, DatabaseConfig
from crypto_analysis.extractor import (
    ScanCryptoData,
    extract_scan_crypto_data,
    build_host_lookup,
)


def _make_db() -> Database:
    """Return a fresh in-memory SQLite DB with schema created."""
    db = Database(DatabaseConfig(sqlite_path=":memory:", retry_attempts=1, retry_backoff=0))
    db.ensure_schema()
    return db


def _seed_full_scan(db: Database) -> dict:
    """Insert a realistic scan with one host, one port, and one row in every
    analysis table.  Returns a dict of all generated IDs."""
    scan_id = db.create_scan(target_input="192.168.1.0/24")
    host_id = db.upsert_host(
        scan_id=scan_id,
        ip_address="192.168.1.10",
        hostname="router.local",
        alive=True,
    )
    port_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="tcp",
        port=22,
        status="open",
        response_ms=5.0,
    )
    ssh_id = db.insert_ssh_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_id,
        success=True,
        banner="SSH-2.0-OpenSSH_8.9p1",
        host_key_type="ssh-ed25519",
        host_key_fingerprint="SHA256:abcdef",
        raw_host_key=None,
        kex_algorithms=["curve25519-sha256", "diffie-hellman-group16-sha512"],
        host_key_algorithms=["ssh-ed25519", "rsa-sha2-512"],
        ciphers_c2s=["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"],
        ciphers_s2c=["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"],
        macs_c2s=["hmac-sha2-256-etm@openssh.com"],
        macs_s2c=["hmac-sha2-256-etm@openssh.com"],
        compression_c2s=["none"],
        compression_s2c=["none"],
        error=None,
    )

    port_tls_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="tcp",
        port=443,
        status="open",
        response_ms=12.0,
    )
    tls_id = db.insert_tls_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_tls_id,
        success=True,
        tls_version="TLSv1.3",
        cipher_name="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        alpn="h2",
        sni="router.local",
        cert_pem="-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
        cert_sha256="aabbccdd",
        error=None,
    )

    port_smtp_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="tcp",
        port=25,
        status="open",
        response_ms=20.0,
    )
    starttls_id = db.insert_starttls_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_smtp_id,
        service="smtp",
        success=True,
        tls_version="TLSv1.2",
        cipher_name="ECDHE-RSA-AES256-GCM-SHA384",
        cipher_bits=256,
        alpn=None,
        sni="mail.local",
        cert_pem="-----BEGIN CERTIFICATE-----\nxyz\n-----END CERTIFICATE-----",
        cert_sha256="ddccbbaa",
        error=None,
    )

    port_pg_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="tcp",
        port=5432,
        status="open",
        response_ms=8.0,
    )
    db_crypto_id = db.insert_db_crypto_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_pg_id,
        service="postgresql",
        success=True,
        supports_tls=True,
        tls_version="TLSv1.3",
        cipher_name="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        alpn=None,
        sni="db.local",
        cert_pem="-----BEGIN CERTIFICATE-----\npg\n-----END CERTIFICATE-----",
        cert_sha256="11223344",
        error=None,
    )

    port_vpn_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="udp",
        port=500,
        status="open",
        response_ms=30.0,
    )
    vpn_id = db.insert_vpn_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_vpn_id,
        service="ike",
        protocol="udp",
        success=True,
        response_hex="deadbeef",
        metadata={"ike_version": "IKEv2", "transforms": ["AES-CBC-256"]},
        error=None,
    )

    port_quic_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="udp",
        port=443,
        status="open",
        response_ms=15.0,
    )
    quic_id = db.insert_quic_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_quic_id,
        success=True,
        versions=["0x00000001", "0x6b3343cf"],
        response_hex="abcdef",
        error=None,
    )

    port_mqtt_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="tcp",
        port=8883,
        status="open",
        response_ms=18.0,
    )
    mqtt_id = db.insert_mqtt_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_mqtt_id,
        service="mqtt",
        success=True,
        tls_version="TLSv1.2",
        cipher_name="ECDHE-RSA-AES128-GCM-SHA256",
        cipher_bits=128,
        cert_pem="-----BEGIN CERTIFICATE-----\nmqtt\n-----END CERTIFICATE-----",
        cert_sha256="55667788",
        connack_code=0,
        response_hex=None,
        error=None,
    )

    port_redis_id = db.upsert_port(
        scan_id=scan_id,
        host_id=host_id,
        protocol="tcp",
        port=6379,
        status="open",
        response_ms=3.0,
    )
    other_id = db.insert_other_service(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_redis_id,
        service="redis",
        protocol="tcp",
        success=True,
        tls_version=None,
        cipher_name=None,
        cipher_bits=None,
        cert_pem=None,
        cert_sha256=None,
        response_hex="2b504f4e47",
        metadata={"plaintext": True},
        error=None,
    )

    cert_id = db.insert_certificate_analysis(
        scan_id=scan_id,
        host_id=host_id,
        port_id=port_tls_id,
        service="https",
        protocol="tcp",
        source="tls",
        cert_pem="-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
        cert_sha256="aabbccdd",
        subject="CN=router.local",
        issuer="CN=Test CA",
        serial_number="01",
        not_before="2024-01-01T00:00:00Z",
        not_after="2025-01-01T00:00:00Z",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_type="RSA",
        public_key_bits=2048,
        san=["router.local", "192.168.1.10"],
        metadata={"ocsp_stapling": False},
        is_self_signed=False,
        is_expired=False,
        days_to_expiry=200,
        error=None,
    )

    return {
        "scan_id": scan_id,
        "host_id": host_id,
        "port_id": port_id,
        "ssh_id": ssh_id,
        "tls_id": tls_id,
        "starttls_id": starttls_id,
        "db_crypto_id": db_crypto_id,
        "vpn_id": vpn_id,
        "quic_id": quic_id,
        "mqtt_id": mqtt_id,
        "other_id": other_id,
        "cert_id": cert_id,
    }


# ── Tests ────────────────────────────────────────────────────────────────────


class TestExtractScanCryptoData(unittest.TestCase):
    """extract_scan_crypto_data returns correct ScanCryptoData."""

    def setUp(self) -> None:
        self.db = _make_db()
        self.ids = _seed_full_scan(self.db)

    def tearDown(self) -> None:
        self.db.close()

    def test_returns_scan_crypto_data(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertIsInstance(data, ScanCryptoData)

    def test_scan_id_matches(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(data.scan_id, self.ids["scan_id"])

    # ── Hosts / Ports ────────────────────────────────────────────────────

    def test_hosts(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.hosts), 1)
        self.assertEqual(data.hosts[0]["ip_address"], "192.168.1.10")
        self.assertEqual(data.hosts[0]["hostname"], "router.local")

    def test_ports(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        # We inserted 7 ports (22, 443, 25, 5432, 500, 443/udp, 8883, 6379)
        self.assertGreaterEqual(len(data.ports), 7)

    # ── SSH ───────────────────────────────────────────────────────────────

    def test_ssh_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.ssh_results), 1)

    def test_ssh_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        ssh = data.ssh_results[0]
        self.assertEqual(ssh["banner"], "SSH-2.0-OpenSSH_8.9p1")
        self.assertEqual(ssh["host_key_type"], "ssh-ed25519")
        self.assertIn("curve25519-sha256", ssh["kex_algorithms"])
        self.assertIn("aes256-gcm@openssh.com", ssh["ciphers_c2s"])
        self.assertIn("hmac-sha2-256-etm@openssh.com", ssh["macs_c2s"])

    def test_ssh_failed_excluded(self) -> None:
        """SSH rows with success=false should NOT appear."""
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=22, status="open", response_ms=5.0)
        db.insert_ssh_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            success=False, banner=None, host_key_type=None,
            host_key_fingerprint=None, raw_host_key=None,
            kex_algorithms=[], host_key_algorithms=[], ciphers_c2s=[], ciphers_s2c=[],
            macs_c2s=[], macs_s2c=[], compression_c2s=[], compression_s2c=[],
            error="connection refused",
        )
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(len(data.ssh_results), 0)
        db.close()

    # ── TLS ───────────────────────────────────────────────────────────────

    def test_tls_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.tls_results), 1)

    def test_tls_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        tls = data.tls_results[0]
        self.assertEqual(tls["tls_version"], "TLSv1.3")
        self.assertEqual(tls["cipher_name"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(tls["cipher_bits"], 256)

    def test_tls_failed_excluded(self) -> None:
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=443, status="open", response_ms=5.0)
        db.insert_tls_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            success=False, tls_version=None, cipher_name=None, cipher_bits=None,
            alpn=None, sni=None, cert_pem=None, cert_sha256=None,
            error="handshake_failure",
        )
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(len(data.tls_results), 0)
        db.close()

    # ── STARTTLS ──────────────────────────────────────────────────────────

    def test_starttls_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.starttls_results), 1)

    def test_starttls_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        st = data.starttls_results[0]
        self.assertEqual(st["service"], "smtp")
        self.assertEqual(st["cipher_name"], "ECDHE-RSA-AES256-GCM-SHA384")

    def test_starttls_failed_excluded(self) -> None:
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=587, status="open", response_ms=5.0)
        db.insert_starttls_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            service="smtp", success=False,
            tls_version=None, cipher_name=None, cipher_bits=None,
            alpn=None, sni=None, cert_pem=None, cert_sha256=None,
            error="starttls_unsupported",
        )
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(len(data.starttls_results), 0)
        db.close()

    # ── DB Crypto ─────────────────────────────────────────────────────────

    def test_db_crypto_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.db_crypto_results), 1)

    def test_db_crypto_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        dbc = data.db_crypto_results[0]
        self.assertEqual(dbc["service"], "postgresql")
        self.assertTrue(dbc["supports_tls"])
        self.assertEqual(dbc["tls_version"], "TLSv1.3")

    def test_db_crypto_includes_failed(self) -> None:
        """db_crypto_results should include ALL rows (no success filter)."""
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=3306, status="open", response_ms=5.0)
        db.insert_db_crypto_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            service="mysql", success=False, supports_tls=False,
            tls_version=None, cipher_name=None, cipher_bits=None,
            alpn=None, sni=None, cert_pem=None, cert_sha256=None,
            error="tls_not_supported",
        )
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(len(data.db_crypto_results), 1)
        self.assertFalse(data.db_crypto_results[0]["supports_tls"])
        db.close()

    # ── VPN ───────────────────────────────────────────────────────────────

    def test_vpn_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.vpn_results), 1)

    def test_vpn_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        vpn = data.vpn_results[0]
        self.assertEqual(vpn["service"], "ike")
        meta = vpn["metadata"]
        self.assertEqual(meta["ike_version"], "IKEv2")

    # ── QUIC ──────────────────────────────────────────────────────────────

    def test_quic_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.quic_results), 1)

    def test_quic_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        quic = data.quic_results[0]
        self.assertIn("0x00000001", quic["versions"])
        self.assertIn("0x6b3343cf", quic["versions"])

    def test_quic_failed_excluded(self) -> None:
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="udp", port=443, status="open", response_ms=5.0)
        db.insert_quic_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            success=False, versions=[], response_hex=None,
            error="no_response",
        )
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(len(data.quic_results), 0)
        db.close()

    # ── MQTT ──────────────────────────────────────────────────────────────

    def test_mqtt_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.mqtt_results), 1)

    def test_mqtt_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        mqtt = data.mqtt_results[0]
        self.assertEqual(mqtt["service"], "mqtt")
        self.assertEqual(mqtt["tls_version"], "TLSv1.2")
        self.assertEqual(mqtt["connack_code"], 0)

    # ── Other Services ────────────────────────────────────────────────────

    def test_other_services_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.other_services_results), 1)

    def test_other_services_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        oth = data.other_services_results[0]
        self.assertEqual(oth["service"], "redis")
        self.assertIsNone(oth["tls_version"])
        self.assertTrue(oth["metadata"]["plaintext"])

    # ── Certificate ───────────────────────────────────────────────────────

    def test_certificate_results_count(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        self.assertEqual(len(data.certificate_results), 1)

    def test_certificate_results_content(self) -> None:
        data = extract_scan_crypto_data(self.db, self.ids["scan_id"])
        cert = data.certificate_results[0]
        self.assertEqual(cert["subject"], "CN=router.local")
        self.assertEqual(cert["issuer"], "CN=Test CA")
        self.assertEqual(cert["signature_algorithm"], "sha256WithRSAEncryption")
        self.assertEqual(cert["public_key_type"], "RSA")
        self.assertEqual(cert["public_key_bits"], 2048)
        self.assertIn("router.local", cert["san"])
        self.assertFalse(cert["is_self_signed"])
        self.assertFalse(cert["is_expired"])
        self.assertEqual(cert["days_to_expiry"], 200)


class TestExtractEmptyScan(unittest.TestCase):
    """extract_scan_crypto_data on a scan with no analysis data."""

    def test_all_lists_empty(self) -> None:
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(data.scan_id, scan_id)
        self.assertEqual(data.hosts, [])
        self.assertEqual(data.ports, [])
        self.assertEqual(data.ssh_results, [])
        self.assertEqual(data.tls_results, [])
        self.assertEqual(data.starttls_results, [])
        self.assertEqual(data.db_crypto_results, [])
        self.assertEqual(data.vpn_results, [])
        self.assertEqual(data.quic_results, [])
        self.assertEqual(data.mqtt_results, [])
        self.assertEqual(data.other_services_results, [])
        self.assertEqual(data.certificate_results, [])
        db.close()


class TestExtractMultipleHosts(unittest.TestCase):
    """Multiple hosts in the same scan."""

    def test_two_hosts_two_ssh(self) -> None:
        db = _make_db()
        scan_id = db.create_scan(target_input="10.0.0.0/24")
        h1 = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1", hostname=None, alive=True)
        h2 = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.2", hostname=None, alive=True)
        p1 = db.upsert_port(scan_id=scan_id, host_id=h1, protocol="tcp", port=22, status="open", response_ms=5.0)
        p2 = db.upsert_port(scan_id=scan_id, host_id=h2, protocol="tcp", port=22, status="open", response_ms=6.0)
        for host_id, port_id in [(h1, p1), (h2, p2)]:
            db.insert_ssh_analysis(
                scan_id=scan_id, host_id=host_id, port_id=port_id,
                success=True, banner="SSH-2.0-Test", host_key_type="ssh-ed25519",
                host_key_fingerprint="SHA256:x", raw_host_key=None,
                kex_algorithms=["curve25519-sha256"],
                host_key_algorithms=["ssh-ed25519"],
                ciphers_c2s=["aes128-ctr"], ciphers_s2c=["aes128-ctr"],
                macs_c2s=["hmac-sha2-256"], macs_s2c=["hmac-sha2-256"],
                compression_c2s=["none"], compression_s2c=["none"],
                error=None,
            )
        data = extract_scan_crypto_data(db, scan_id)
        self.assertEqual(len(data.hosts), 2)
        self.assertEqual(len(data.ssh_results), 2)
        host_ids = {r["host_id"] for r in data.ssh_results}
        self.assertEqual(host_ids, {h1, h2})
        db.close()


class TestExtractScanIsolation(unittest.TestCase):
    """Data from one scan_id does not leak into another."""

    def test_isolation(self) -> None:
        db = _make_db()
        s1 = db.create_scan(target_input="10.0.0.0/24")
        s2 = db.create_scan(target_input="172.16.0.0/16")
        h1 = db.upsert_host(scan_id=s1, ip_address="10.0.0.1", hostname=None, alive=True)
        h2 = db.upsert_host(scan_id=s2, ip_address="172.16.0.1", hostname=None, alive=True)
        p1 = db.upsert_port(scan_id=s1, host_id=h1, protocol="tcp", port=22, status="open", response_ms=5.0)
        p2 = db.upsert_port(scan_id=s2, host_id=h2, protocol="tcp", port=22, status="open", response_ms=6.0)
        db.insert_ssh_analysis(
            scan_id=s1, host_id=h1, port_id=p1,
            success=True, banner="SSH-2.0-A", host_key_type="ssh-ed25519",
            host_key_fingerprint="SHA256:a", raw_host_key=None,
            kex_algorithms=["curve25519-sha256"], host_key_algorithms=["ssh-ed25519"],
            ciphers_c2s=["aes128-ctr"], ciphers_s2c=["aes128-ctr"],
            macs_c2s=["hmac-sha2-256"], macs_s2c=["hmac-sha2-256"],
            compression_c2s=["none"], compression_s2c=["none"], error=None,
        )
        db.insert_ssh_analysis(
            scan_id=s2, host_id=h2, port_id=p2,
            success=True, banner="SSH-2.0-B", host_key_type="ssh-rsa",
            host_key_fingerprint="SHA256:b", raw_host_key=None,
            kex_algorithms=["diffie-hellman-group14-sha256"], host_key_algorithms=["ssh-rsa"],
            ciphers_c2s=["aes256-ctr"], ciphers_s2c=["aes256-ctr"],
            macs_c2s=["hmac-sha1"], macs_s2c=["hmac-sha1"],
            compression_c2s=["none"], compression_s2c=["none"], error=None,
        )
        data1 = extract_scan_crypto_data(db, s1)
        data2 = extract_scan_crypto_data(db, s2)
        self.assertEqual(len(data1.ssh_results), 1)
        self.assertEqual(data1.ssh_results[0]["banner"], "SSH-2.0-A")
        self.assertEqual(len(data2.ssh_results), 1)
        self.assertEqual(data2.ssh_results[0]["banner"], "SSH-2.0-B")
        db.close()


class TestBuildHostLookup(unittest.TestCase):
    """build_host_lookup returns correct {host_id: ip} mapping."""

    def test_lookup(self) -> None:
        db = _make_db()
        ids = _seed_full_scan(db)
        data = extract_scan_crypto_data(db, ids["scan_id"])
        lookup = build_host_lookup(data)
        self.assertIn(ids["host_id"], lookup)
        self.assertEqual(lookup[ids["host_id"]], "192.168.1.10")
        db.close()

    def test_empty(self) -> None:
        data = ScanCryptoData(scan_id="x")
        lookup = build_host_lookup(data)
        self.assertEqual(lookup, {})


if __name__ == "__main__":
    unittest.main()
