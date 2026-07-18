"""Tests for host_inspection.persistence against an in-memory SQLite Database."""
from __future__ import annotations

from discovery_module.db import Database, DatabaseConfig
from host_inspection.models import (
    HostInspectionReport,
    RuntimeInfo,
    ServiceInspection,
)
from host_inspection.persistence import persist_inspection_report


def _make_db():
    db = Database(DatabaseConfig(sqlite_path=":memory:"))
    db.ensure_schema()
    return db


def _sample_report():
    return HostInspectionReport(
        host="10.0.10.5",
        reachable=True,
        os_name="Ubuntu",
        os_version="22.04",
        services=[
            ServiceInspection(
                port=22, protocol="tcp", process_name="sshd",
                binary_path="/usr/sbin/sshd", exposure="network",
                discovered_by_network_scan=True,
                runtimes=[RuntimeInfo(name="openssh", version="8.9p1", binary_path="/usr/sbin/sshd")],
                config_paths=["/etc/ssh/sshd_config"],
                notes=[],
            ),
            ServiceInspection(
                port=5432, protocol="tcp", process_name="postgres",
                binary_path="/usr/lib/postgresql/14/bin/postgres", exposure="localhost",
                discovered_by_network_scan=False,
                runtimes=[RuntimeInfo(name="openssl", version="1.1.1f")],
                config_paths=[],
                notes=[],
            ),
        ],
    )


def test_persist_reachable_report():
    db = _make_db()
    scan_id = db.create_scan(target_input="10.0.10.0/24")
    run_id = persist_inspection_report(db, scan_id, _sample_report())
    assert run_id

    runs = db.list_host_inspection_runs(scan_id)
    assert len(runs) == 1
    assert runs[0]["os_name"] == "Ubuntu"

    services = db.list_host_inspection_services(scan_id)
    assert len(services) == 2
    by_port = {s["port"]: s for s in services}
    assert by_port[22]["runtimes"][0]["name"] == "openssh"
    assert by_port[22]["runtimes"][0]["version"] == "8.9p1"
    assert by_port[5432]["exposure"] == "localhost"
    assert by_port[5432]["discovered_by_network_scan"] in (False, 0)
    db.close()


def test_persist_unreachable_report():
    db = _make_db()
    scan_id = db.create_scan(target_input="10.0.10.0/24")
    report = HostInspectionReport(host="10.0.10.9", reachable=False, error="Auth failed")
    persist_inspection_report(db, scan_id, report)

    runs = db.list_host_inspection_runs(scan_id)
    assert len(runs) == 1
    assert runs[0]["reachable"] in (False, 0)
    assert runs[0]["error"] == "Auth failed"
    assert len(db.list_host_inspection_services(scan_id)) == 0
    db.close()
