import sqlite3
import unittest

from discovery_module.cache import InMemoryCache
from discovery_module.db import Database, DatabaseConfig


class TestDatabase(unittest.TestCase):
    def test_retry_logic(self) -> None:
        db = Database(DatabaseConfig(sqlite_path=":memory:", retry_attempts=2, retry_backoff=0))
        calls = {"count": 0}

        def action() -> str:
            calls["count"] += 1
            if calls["count"] == 1:
                raise sqlite3.OperationalError("database is locked")
            return "ok"

        result = db._run_with_retry(action)
        self.assertEqual(result, "ok")
        self.assertEqual(calls["count"], 2)
        db.close()

    def test_list_hosts_cache(self) -> None:
        cache = InMemoryCache(default_ttl=60)
        db = Database(DatabaseConfig(sqlite_path=":memory:"), cache=cache)
        db.ensure_schema()

        scan_id = db.create_scan(target_input="10.0.0.0/24")
        db.upsert_host(
            scan_id=scan_id,
            ip_address="10.0.0.1",
            hostname="host1",
            alive=True,
        )

        first = db.list_hosts(scan_id)
        self.assertEqual(len(first), 1)

        cursor = db.conn.cursor()
        cursor.execute("DELETE FROM discovery_host")
        db.conn.commit()
        cursor.close()

        second = db.list_hosts(scan_id)
        self.assertEqual(second, first)
        db.close()

    def test_schema_and_inserts(self) -> None:
        db = Database(DatabaseConfig(sqlite_path=":memory:"))
        db.ensure_schema()

        scan_id = db.create_scan(
            target_input="10.0.0.0/24",
            scope_note="local-only",
            tcp_scan_timeout=1.0,
            tcp_scan_workers=10,
            udp_scan_timeout=1.0,
            udp_scan_retries=2,
            aggressive_udp=False,
            phantom_check=True,
        )
        host_id = db.upsert_host(
            scan_id=scan_id,
            ip_address="10.0.0.1",
            hostname=None,
            alive=True,
        )
        port_id = db.upsert_port(
            scan_id=scan_id,
            host_id=host_id,
            protocol="tcp",
            port=22,
            status="open",
            response_ms=10.0,
        )
        db.insert_banner(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            protocol="tcp",
            service_hint="ssh",
            banner="SSH-2.0-Test",
        )
        db.insert_phantom(
            scan_id=scan_id,
            host_id=host_id,
            phantom_detected=False,
            details=None,
        )
        db.insert_ssh_analysis(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            success=True,
            banner="SSH-2.0-Test",
            host_key_type="ssh-ed25519",
            host_key_fingerprint="SHA256:xyz",
            raw_host_key=None,
            kex_algorithms=["curve25519-sha256"],
            host_key_algorithms=["ssh-ed25519"],
            ciphers_c2s=["aes128-ctr"],
            ciphers_s2c=["aes128-ctr"],
            macs_c2s=["hmac-sha2-256"],
            macs_s2c=["hmac-sha2-256"],
            compression_c2s=["none"],
            compression_s2c=["none"],
            error=None,
        )
        db.insert_tls_analysis(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            success=True,
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_128_GCM_SHA256",
            cipher_bits=128,
            alpn="h2",
            sni="example.local",
            cert_pem="-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
            cert_sha256="deadbeef",
            error=None,
        )
        db.insert_starttls_analysis(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            service="smtp",
            success=True,
            tls_version="TLSv1.2",
            cipher_name="ECDHE-RSA-AES256-GCM-SHA384",
            cipher_bits=256,
            alpn=None,
            sni="mail.example",
            cert_pem="-----BEGIN CERTIFICATE-----\nxyz\n-----END CERTIFICATE-----",
            cert_sha256="beefdead",
            error=None,
        )
        db.insert_db_crypto_analysis(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            service="postgresql",
            success=True,
            supports_tls=True,
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_128_GCM_SHA256",
            cipher_bits=128,
            alpn=None,
            sni="db.example",
            cert_pem="-----BEGIN CERTIFICATE-----\npg\n-----END CERTIFICATE-----",
            cert_sha256="cafebabe",
            error=None,
        )
        db.insert_vpn_analysis(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            service="openvpn",
            protocol="udp",
            success=False,
            response_hex=None,
            metadata={"openvpn_reset_response": "false"},
            error="no_response",
        )
        db.insert_quic_analysis(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            success=True,
            versions=["0x00000001"],
            response_hex="deadbeef",
            error=None,
        )
        db.update_scan_stats(scan_id, tcp_open_count=1, status="completed")

        cursor = db.conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM discovery_scan")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM discovery_host")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM discovery_port")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM discovery_service_banner")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM discovery_phantom")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM ssh_analysis_result")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM tls_analysis_result")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM starttls_analysis_result")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM db_crypto_analysis_result")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM vpn_analysis_result")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.execute("SELECT COUNT(*) FROM quic_analysis_result")
        self.assertEqual(cursor.fetchone()[0], 1)
        cursor.close()
        db.close()


    def test_starttls_banner_via_insert_banner(self) -> None:
        """STARTTLS greeting banner must be persistable via insert_banner."""
        db = Database(DatabaseConfig(sqlite_path=":memory:"))
        db.ensure_schema()

        scan_id = db.create_scan(target_input="10.0.0.1")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1",
                                  hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id,
                                  protocol="tcp", port=25, status="open")

        # Simulate what run_full_scan.py now does after insert_starttls_analysis
        db.insert_starttls_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            service="smtp", success=True,
            tls_version="TLSv1.2", cipher_name="ECDHE-RSA-AES256-GCM-SHA384",
            cipher_bits=256, alpn=None, sni=None,
            cert_pem=None, cert_sha256=None, error=None,
        )
        greeting = "220 mail.example.com ESMTP Postfix (Ubuntu)"
        db.insert_banner(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            protocol="tcp", service_hint="smtp", banner=greeting,
        )

        cursor = db.conn.cursor()
        cursor.execute(
            "SELECT banner, service_hint FROM discovery_service_banner "
            "WHERE service_hint = 'smtp'"
        )
        row = cursor.fetchone()
        cursor.close()
        db.close()

        self.assertIsNotNone(row, "STARTTLS banner not found in discovery_service_banner")
        self.assertEqual(row[0], greeting)
        self.assertEqual(row[1], "smtp")

    def test_starttls_banner_none_not_inserted(self) -> None:
        """When r.banner is None, no banner row should be created (guards the if r.banner check)."""
        db = Database(DatabaseConfig(sqlite_path=":memory:"))
        db.ensure_schema()

        scan_id = db.create_scan(target_input="10.0.0.1")
        host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.0.1",
                                  hostname=None, alive=True)
        port_id = db.upsert_port(scan_id=scan_id, host_id=host_id,
                                  protocol="tcp", port=587, status="open")

        db.insert_starttls_analysis(
            scan_id=scan_id, host_id=host_id, port_id=port_id,
            service="smtp", success=False,
            tls_version=None, cipher_name=None, cipher_bits=None,
            alpn=None, sni=None, cert_pem=None, cert_sha256=None,
            error="connection_refused",
        )
        # banner is None → insert_banner NOT called
        cursor = db.conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM discovery_service_banner")
        count = cursor.fetchone()[0]
        cursor.close()
        db.close()

        self.assertEqual(count, 0, "No banner should be inserted when r.banner is None")


class TestSmbAnalysisPersistence(unittest.TestCase):
    def setUp(self):
        self.db = Database(DatabaseConfig(sqlite_path=":memory:"))
        self.db.ensure_schema()
        self.scan_id = self.db.create_scan(target_input="10.0.0.1")
        self.host_id = self.db.upsert_host(
            scan_id=self.scan_id, ip_address="10.0.0.1",
            hostname=None, alive=True,
        )
        self.port_id = self.db.upsert_port(
            scan_id=self.scan_id, host_id=self.host_id,
            protocol="tcp", port=445, status="open",
        )

    def tearDown(self):
        self.db.close()

    def test_insert_smb_analysis_persisted(self):
        """insert_smb_analysis creates a row retrievable by list_smb_results."""
        self.db.insert_smb_analysis(
            scan_id=self.scan_id,
            host_id=self.host_id,
            port_id=self.port_id,
            success=True,
            smb1_supported=True,
            dialects=["SMB2.0.2", "SMB2.1"],
            signing_required=False,
            signing_enabled=True,
            max_dialect="SMB2.1",
            error=None,
        )
        rows = self.db.list_smb_results(self.scan_id)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertTrue(row["success"])
        self.assertTrue(row["smb1_supported"])
        self.assertFalse(row["signing_required"])
        self.assertTrue(row["signing_enabled"])
        self.assertEqual(row["max_dialect"], "SMB2.1")
        self.assertIsNone(row["error"])

    def test_smb_dialects_json_roundtrip(self):
        """Dialects list must survive JSON serialisation in SQLite TEXT column."""
        dialects = ["SMB3.0", "SMB3.1.1"]
        self.db.insert_smb_analysis(
            scan_id=self.scan_id,
            host_id=self.host_id,
            port_id=self.port_id,
            success=True,
            smb1_supported=False,
            dialects=dialects,
            signing_required=True,
            signing_enabled=True,
            max_dialect="SMB3.1.1",
            error=None,
        )
        rows = self.db.list_smb_results(self.scan_id)
        self.assertEqual(rows[0]["dialects"], dialects)

    def test_smb_no_results_empty_list(self):
        """list_smb_results returns [] when no SMB rows exist."""
        rows = self.db.list_smb_results(self.scan_id)
        self.assertEqual(rows, [])

    def test_smb_failed_probe_persisted(self):
        """Failed SMB probe (success=False, error set) is also persisted."""
        self.db.insert_smb_analysis(
            scan_id=self.scan_id,
            host_id=self.host_id,
            port_id=self.port_id,
            success=False,
            smb1_supported=False,
            dialects=[],
            signing_required=False,
            signing_enabled=False,
            max_dialect=None,
            error="no_smb_response",
        )
        rows = self.db.list_smb_results(self.scan_id)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["success"])
        self.assertEqual(rows[0]["error"], "no_smb_response")


class TestManualFindingUpdate(unittest.TestCase):
    """update_manual_finding must distinguish 'not submitted' from 'clear'.

    Regression guard: the web inline editor passes None for fields the form did
    not submit (leave unchanged) and "" for fields the analyst blanked (clear).
    The writer must skip None but persist "" — otherwise blanks silently do
    nothing (the bug an earlier ``_w()`` wrapper reintroduced).
    """

    def setUp(self) -> None:
        self.db = Database(DatabaseConfig(sqlite_path=":memory:"))
        self.db.ensure_schema()
        self.scan_id = self.db.create_scan(target_input="10.0.0.1")
        self.fid = self.db.insert_manual_finding(
            scan_id=self.scan_id, canonical_name="TestAlg", severity="high",
            ip_address="10.0.0.1", port=443, protocol="tcp", service_type="tls",
            attack_vector="orig attack", recommendation="orig rec",
        )

    def _row(self):
        return self.db.list_manual_findings(self.scan_id)[0]

    def test_none_leaves_field_unchanged(self) -> None:
        self.db.update_manual_finding(self.fid, recommendation=None)
        self.assertEqual(self._row()["recommendation"], "orig rec")

    def test_blank_clears_field(self) -> None:
        self.db.update_manual_finding(self.fid, recommendation="")
        self.assertEqual(self._row()["recommendation"], "")

    def test_value_updates_field(self) -> None:
        self.db.update_manual_finding(self.fid, recommendation="new rec")
        self.assertEqual(self._row()["recommendation"], "new rec")

    def test_update_only_touches_submitted_field(self) -> None:
        # Clearing recommendation must not disturb attack_vector.
        self.db.update_manual_finding(self.fid, recommendation="")
        self.assertEqual(self._row()["attack_vector"], "orig attack")


if __name__ == "__main__":
    unittest.main()
