"""Tests for host-inspection DB persistence (host_inspection_run/service)."""
import unittest

from discovery_module.db import Database, DatabaseConfig


class TestHostInspectionDb(unittest.TestCase):
    def setUp(self) -> None:
        self.db = Database(DatabaseConfig(sqlite_path=":memory:"))
        self.db.ensure_schema()
        self.scan_id = self.db.create_scan(target_input="10.0.10.0/24")

    def tearDown(self) -> None:
        self.db.close()

    def test_insert_run_and_list(self) -> None:
        run_id = self.db.insert_host_inspection_run(
            scan_id=self.scan_id,
            ip_address="10.0.10.5",
            reachable=True,
            os_name="Ubuntu",
            os_version="22.04",
        )
        self.assertTrue(run_id)
        runs = self.db.list_host_inspection_runs(self.scan_id)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["ip_address"], "10.0.10.5")
        self.assertEqual(runs[0]["os_name"], "Ubuntu")
        self.assertTrue(runs[0]["reachable"])

    def test_insert_service_and_list_with_json(self) -> None:
        run_id = self.db.insert_host_inspection_run(
            scan_id=self.scan_id, ip_address="10.0.10.5", reachable=True
        )
        self.db.insert_host_inspection_service(
            run_id=run_id,
            scan_id=self.scan_id,
            ip_address="10.0.10.5",
            port=8443,
            protocol="tcp",
            process_name="java",
            binary_path="/usr/bin/java",
            exposure="network",
            discovered_by_network_scan=True,
            runtimes=[{"name": "jdk", "version": "1.8.0_292", "binary_path": "/usr/bin/java"}],
            config_paths=["/opt/app/app.conf"],
            notes=[],
        )
        services = self.db.list_host_inspection_services(self.scan_id)
        self.assertEqual(len(services), 1)
        svc = services[0]
        self.assertEqual(svc["port"], 8443)
        self.assertEqual(svc["process_name"], "java")
        # JSON round-trips back to Python structures
        self.assertEqual(svc["runtimes"][0]["name"], "jdk")
        self.assertEqual(svc["runtimes"][0]["version"], "1.8.0_292")
        self.assertEqual(svc["config_paths"], ["/opt/app/app.conf"])

    def test_unreachable_run_records_error(self) -> None:
        self.db.insert_host_inspection_run(
            scan_id=self.scan_id,
            ip_address="10.0.10.9",
            reachable=False,
            error="Authentication failed",
        )
        runs = self.db.list_host_inspection_runs(self.scan_id)
        self.assertFalse(runs[0]["reachable"])
        self.assertEqual(runs[0]["error"], "Authentication failed")

    def test_services_scoped_by_scan(self) -> None:
        other_scan = self.db.create_scan(target_input="10.1.30.0/24")
        run_id = self.db.insert_host_inspection_run(
            scan_id=self.scan_id, ip_address="10.0.10.5", reachable=True
        )
        self.db.insert_host_inspection_service(
            run_id=run_id, scan_id=self.scan_id, ip_address="10.0.10.5",
            port=22, protocol="tcp", process_name="sshd", binary_path="/usr/sbin/sshd",
            exposure="network", discovered_by_network_scan=True,
            runtimes=[], config_paths=[], notes=[],
        )
        # The other scan has no inspection services.
        self.assertEqual(len(self.db.list_host_inspection_services(other_scan)), 0)
        self.assertEqual(len(self.db.list_host_inspection_services(self.scan_id)), 1)


if __name__ == "__main__":
    unittest.main()
