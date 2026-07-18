"""Tests for manual (analyst-entered) crypto finding DB persistence."""
import unittest

from discovery_module.db import Database, DatabaseConfig


class TestManualFindingDb(unittest.TestCase):
    def setUp(self) -> None:
        self.db = Database(DatabaseConfig(sqlite_path=":memory:"))
        self.db.ensure_schema()
        self.scan_id = self.db.create_scan(target_input="10.0.10.0/24")

    def tearDown(self) -> None:
        self.db.close()

    def test_insert_minimal_and_list(self) -> None:
        fid = self.db.insert_manual_finding(
            scan_id=self.scan_id, canonical_name="SHA-1",
            ip_address="10.1.30.162", port=26257, service_type="CockroachDB",
        )
        self.assertTrue(fid)
        rows = self.db.list_manual_findings(self.scan_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["canonical_name"], "SHA-1")
        self.assertEqual(rows[0]["port"], 26257)
        self.assertIsNone(rows[0]["recommendation"])

    def test_insert_full_cpt(self) -> None:
        self.db.insert_manual_finding(
            scan_id=self.scan_id, canonical_name="CustomAlgoX", severity="high",
            ip_address="10.0.0.9", port=9999, protocol="tcp", service_type="SecretSvc",
            oid="1.2.3.4", algorithm_role="Key exchange on hidden service",
            attack_vector="Theoretical lattice attack",
            recommendation="Migrate to ML-KEM-768.",
        )
        row = self.db.list_manual_findings(self.scan_id)[0]
        self.assertEqual(row["severity"], "high")
        self.assertEqual(row["oid"], "1.2.3.4")
        self.assertEqual(row["recommendation"], "Migrate to ML-KEM-768.")

    def test_delete(self) -> None:
        fid = self.db.insert_manual_finding(scan_id=self.scan_id, canonical_name="RC4")
        self.assertEqual(len(self.db.list_manual_findings(self.scan_id)), 1)
        self.db.delete_manual_finding(fid)
        self.assertEqual(len(self.db.list_manual_findings(self.scan_id)), 0)

    def test_scoped_by_scan(self) -> None:
        other = self.db.create_scan(target_input="10.1.30.0/24")
        self.db.insert_manual_finding(scan_id=self.scan_id, canonical_name="DES")
        self.assertEqual(len(self.db.list_manual_findings(other)), 0)
        self.assertEqual(len(self.db.list_manual_findings(self.scan_id)), 1)

    def test_update_partial(self) -> None:
        fid = self.db.insert_manual_finding(
            scan_id=self.scan_id, canonical_name="SHA-1", severity="low",
            recommendation="old text",
        )
        # Only update the recommendation; severity must be untouched.
        self.db.update_manual_finding(fid, recommendation="migrate to SHA-256")
        row = self.db.list_manual_findings(self.scan_id)[0]
        self.assertEqual(row["recommendation"], "migrate to SHA-256")
        self.assertEqual(row["severity"], "low")

    def test_update_multiple_fields(self) -> None:
        fid = self.db.insert_manual_finding(scan_id=self.scan_id, canonical_name="RC4")
        self.db.update_manual_finding(
            fid, canonical_name="RC4-edited", severity="critical", port=443,
            attack_vector="bias attack",
        )
        row = self.db.list_manual_findings(self.scan_id)[0]
        self.assertEqual(row["canonical_name"], "RC4-edited")
        self.assertEqual(row["severity"], "critical")
        self.assertEqual(row["port"], 443)
        self.assertEqual(row["attack_vector"], "bias attack")

    def test_update_noop_when_no_fields(self) -> None:
        fid = self.db.insert_manual_finding(scan_id=self.scan_id, canonical_name="DES")
        self.db.update_manual_finding(fid)  # no kwargs -> no change, no error
        self.assertEqual(self.db.list_manual_findings(self.scan_id)[0]["canonical_name"], "DES")


class TestFindingOverrideDb(unittest.TestCase):
    def setUp(self) -> None:
        self.db = Database(DatabaseConfig(sqlite_path=":memory:"))
        self.db.ensure_schema()
        self.scan_id = self.db.create_scan(target_input="10.0.10.0/24")

    def tearDown(self) -> None:
        self.db.close()

    def test_upsert_and_list(self) -> None:
        self.db.upsert_finding_override(
            scan_id=self.scan_id, canonical_name="SSHv2", ip_address="10.0.10.5",
            port=22, severity="medium", recommendation="downgrade rationale",
        )
        rows = self.db.list_finding_overrides(self.scan_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "medium")
        self.assertEqual(rows[0]["recommendation"], "downgrade rationale")

    def test_upsert_replaces_same_identity(self) -> None:
        for sev in ("low", "high"):
            self.db.upsert_finding_override(
                scan_id=self.scan_id, canonical_name="SSHv2",
                ip_address="10.0.10.5", port=22, severity=sev,
            )
        rows = self.db.list_finding_overrides(self.scan_id)
        self.assertEqual(len(rows), 1)  # replaced, not duplicated
        self.assertEqual(rows[0]["severity"], "high")

    def test_distinct_identities_coexist(self) -> None:
        self.db.upsert_finding_override(
            scan_id=self.scan_id, canonical_name="SSHv2", ip_address="10.0.10.5", port=22, severity="low")
        self.db.upsert_finding_override(
            scan_id=self.scan_id, canonical_name="SSHv2", ip_address="10.0.10.6", port=22, severity="high")
        self.assertEqual(len(self.db.list_finding_overrides(self.scan_id)), 2)

    def test_delete(self) -> None:
        oid = self.db.upsert_finding_override(
            scan_id=self.scan_id, canonical_name="TLS 1.0", ip_address="10.0.0.1", port=443, severity="critical")
        self.db.delete_finding_override(oid)
        self.assertEqual(len(self.db.list_finding_overrides(self.scan_id)), 0)


if __name__ == "__main__":
    unittest.main()
