#!/usr/bin/env python3
"""Run the optional credentialed (authenticated) deep inspection of one host.

Single entry point shared by the web UI and the interactive CLI, mirroring how
``run_full_scan.py`` is the single entry point for scans. It connects to a host
already discovered by a normal scan, enumerates its services, resolves the
runtime/library versions, and persists the result so the report can validate
remediations against the detected runtime.

Examples
--------
Inline (default — runs in this process)::

    PYTHONPATH=. python scripts/run_host_inspection.py \\
        --scan-id <UUID> --ip 10.0.10.5 \\
        --username ubuntu --key-path /path/key.pem \\
        --db-dsn "postgresql://quwarian:parola123@localhost/quwarian_discovery"

Distributed (dispatch to an existing Celery worker via the global queue)::

    ... --use-celery
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Tuple

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from discovery_module.db import database_from_env_configured  # noqa: E402


def _collect_network_ports(db, scan_id: str, ip: str) -> List[Tuple[str, int]]:
    """Return the (protocol, port) pairs the normal scan found for this IP.

    Used so the inspection can flag which services were already visible from the
    network vs. localhost-only / missed. Returns an empty list on any failure —
    correlation is best-effort and never blocks the inspection.
    """
    try:
        hosts = db.list_hosts(scan_id)
        host_ids = {h["id"] for h in hosts if h.get("ip_address") == ip}
        if not host_ids:
            return []
        ports = db.list_ports(scan_id)
        result: List[Tuple[str, int]] = []
        for row in ports:
            if row.get("host_id") in host_ids and row.get("port") is not None:
                result.append(((row.get("protocol") or "tcp").lower(), int(row["port"])))
        return result
    except Exception:
        return []


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Credentialed host inspection (one host).")
    parser.add_argument("--scan-id", required=True, help="Parent scan UUID.")
    parser.add_argument("--ip", required=True, help="Internal IP of the host to inspect.")
    parser.add_argument("--username", default="root", help="SSH username (default: root).")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22).")
    parser.add_argument("--key-path", default=None, help="Path to SSH private key (.pem).")
    parser.add_argument("--key-data", default=None, help="Raw SSH private-key text (pasted PEM body).")
    parser.add_argument("--password", default=None, help="SSH password (alternative to key).")
    parser.add_argument("--key-passphrase", default=None, help="Passphrase for the private key.")
    parser.add_argument("--db-dsn", default=None, help="PostgreSQL DSN (else env config).")
    parser.add_argument(
        "--use-celery", action="store_true",
        help="Dispatch to a Celery worker (global queue) instead of running inline.",
    )
    args = parser.parse_args(argv)

    if not args.key_path and not args.key_data and args.password is None:
        print("[ERROR] Provide one of --key-path, --key-data or --password.", file=sys.stderr)
        return 2

    credentials = {
        "host": args.ip,
        "port": args.port,
        "username": args.username,
        "key_path": args.key_path,
        "key_data": args.key_data,
        "password": args.password,
        "key_passphrase": args.key_passphrase,
    }

    if args.use_celery:
        # Dispatch to an existing worker on the existing 'global' queue (no new queue).
        from tasks.scan_tasks import credentialed_inspect_task
        async_result = credentialed_inspect_task.apply_async(
            kwargs={
                "scan_id": args.scan_id,
                "credentials": credentials,
                "network_ports": None,  # worker recomputes if needed; kept simple
                "db_dsn": args.db_dsn,
            },
            queue="global",
        )
        print(f"[CELERY] Dispatched credentialed inspection task: {async_result.id}")
        return 0

    # Inline path (default).
    from host_inspection.runner import inspect_and_persist

    db = database_from_env_configured(dsn_override=args.db_dsn, auto_setup=False)
    if not db:
        print("[ERROR] No database connection available.", file=sys.stderr)
        return 1
    try:
        network_ports = _collect_network_ports(db, args.scan_id, args.ip)
        summary = inspect_and_persist(db, args.scan_id, credentials, network_ports)
        if summary.get("reachable"):
            print(
                f"[OK] Inspected {summary['ip']}: {summary['services']} services "
                f"(run_id={summary['run_id']})."
            )
            return 0
        print(f"[FAIL] {summary['ip']} not reachable: {summary.get('error')}", file=sys.stderr)
        return 1
    finally:
        try:
            db.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
