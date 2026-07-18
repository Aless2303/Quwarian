"""Tests for host_inspection.runner.inspect_and_persist (no real SSH)."""
from __future__ import annotations

from discovery_module.db import Database, DatabaseConfig
from host_inspection.models import (
    HostInspectionReport,
    RuntimeInfo,
    ServiceInspection,
)
from host_inspection.runner import build_credentials, inspect_and_persist


def _make_db():
    db = Database(DatabaseConfig(sqlite_path=":memory:"))
    db.ensure_schema()
    return db


def test_build_credentials_key():
    creds = build_credentials({"host": "10.0.10.5", "key_path": "/k.pem", "username": "ubuntu"})
    assert creds.host == "10.0.10.5"
    assert creds.username == "ubuntu"
    assert creds.key_path == "/k.pem"
    assert creds.port == 22


def test_build_credentials_password_and_port():
    creds = build_credentials({"host": "h", "password": "pw", "port": 2222})
    assert creds.password == "pw"
    assert creds.port == 2222


def test_inspect_and_persist_reachable():
    db = _make_db()
    scan_id = db.create_scan(target_input="10.0.10.0/24")

    def fake_inspect(ssh_creds, network_ports):
        # Assert the credentials and correlation ports were threaded through.
        assert ssh_creds.host == "10.0.10.5"
        assert ("tcp", 22) in set(network_ports)
        return HostInspectionReport(
            host="10.0.10.5", reachable=True, os_name="Ubuntu", os_version="22.04",
            services=[
                ServiceInspection(
                    port=22, protocol="tcp", process_name="sshd",
                    binary_path="/usr/sbin/sshd", exposure="network",
                    discovered_by_network_scan=True,
                    runtimes=[RuntimeInfo(name="openssh", version="8.9p1")],
                    config_paths=[], notes=[],
                )
            ],
        )

    summary = inspect_and_persist(
        db, scan_id, {"host": "10.0.10.5", "key_path": "/k.pem"},
        network_ports=[("tcp", 22)], inspect_fn=fake_inspect,
    )
    assert summary["reachable"] is True
    assert summary["services"] == 1
    assert summary["ip"] == "10.0.10.5"
    assert db.list_host_inspection_services(scan_id)[0]["process_name"] == "sshd"
    db.close()


def test_inspect_and_persist_unreachable():
    db = _make_db()
    scan_id = db.create_scan(target_input="10.0.10.0/24")

    def fake_inspect(ssh_creds, network_ports):
        return HostInspectionReport(host="10.0.10.9", reachable=False, error="Auth failed")

    summary = inspect_and_persist(
        db, scan_id, {"host": "10.0.10.9", "password": "x"}, inspect_fn=fake_inspect,
    )
    assert summary["reachable"] is False
    assert summary["error"] == "Auth failed"
    runs = db.list_host_inspection_runs(scan_id)
    assert runs[0]["error"] == "Auth failed"
    db.close()
