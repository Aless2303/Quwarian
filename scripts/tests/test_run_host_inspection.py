"""Tests for scripts/run_host_inspection.py (the credentialed-inspection entry point)."""
from __future__ import annotations

import host_inspection.inspector as inspector_mod
from discovery_module.db import Database, DatabaseConfig
from host_inspection.models import HostInspectionReport, RuntimeInfo, ServiceInspection
from scripts import run_host_inspection as rhi


def _seed_scan_with_host(db):
    scan_id = db.create_scan(target_input="10.0.10.0/24")
    host_id = db.upsert_host(scan_id=scan_id, ip_address="10.0.10.5", hostname=None, alive=True)
    db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=22, status="open")
    db.upsert_port(scan_id=scan_id, host_id=host_id, protocol="tcp", port=443, status="open")
    return scan_id


def test_requires_credentials():
    rc = rhi.main(["--scan-id", "x", "--ip", "10.0.10.5"])
    assert rc == 2  # no key, no password


def test_collect_network_ports():
    db = Database(DatabaseConfig(sqlite_path=":memory:"))
    db.ensure_schema()
    scan_id = _seed_scan_with_host(db)
    ports = rhi._collect_network_ports(db, scan_id, "10.0.10.5")
    assert ("tcp", 22) in ports
    assert ("tcp", 443) in ports
    db.close()


def test_inline_path_runs_and_persists(monkeypatch):
    db = Database(DatabaseConfig(sqlite_path=":memory:"))
    db.ensure_schema()
    scan_id = _seed_scan_with_host(db)

    # Stub the real SSH inspector so no network is touched.
    def fake_inspect(ssh_creds, network_ports):
        # network_ports correlation should include the seeded scan ports.
        assert ("tcp", 22) in set(network_ports)
        return HostInspectionReport(
            host=ssh_creds.host, reachable=True, os_name="Ubuntu", os_version="22.04",
            services=[
                ServiceInspection(
                    port=443, protocol="tcp", process_name="nginx",
                    binary_path="/usr/sbin/nginx", exposure="network",
                    discovered_by_network_scan=True,
                    runtimes=[RuntimeInfo(name="openssl", version="1.0.2k")],
                    config_paths=[], notes=[],
                )
            ],
        )

    # runner.inspect_and_persist resolves the inspector from this module at call time.
    monkeypatch.setattr(inspector_mod, "inspect_host_with_credentials", fake_inspect)
    # Make the script use our in-memory db instead of connecting to PostgreSQL.
    monkeypatch.setattr(rhi, "database_from_env_configured", lambda **kw: db)
    # The script closes the db in its finally; keep the in-memory connection alive
    # so the test can verify persistence afterwards.
    monkeypatch.setattr(db, "close", lambda: None)

    rc = rhi.main([
        "--scan-id", scan_id, "--ip", "10.0.10.5",
        "--username", "ubuntu", "--key-path", "/k.pem",
    ])
    assert rc == 0
    services = db.list_host_inspection_services(scan_id)
    assert len(services) == 1
    assert services[0]["process_name"] == "nginx"
    # db.close() is called by the script's finally; calling again is harmless-guarded
