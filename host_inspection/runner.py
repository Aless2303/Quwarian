"""High-level orchestration: inspect a host over SSH and persist the result.

This sits between the Celery task (thin) and the inspection internals. It is a
plain function so it can be unit-tested with an in-memory database and a stubbed
inspector, without Celery or a real SSH host.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .persistence import persist_inspection_report
from .ssh_client import SshCredentials

logger = logging.getLogger(__name__)


def build_credentials(creds: Dict[str, Any]) -> SshCredentials:
    """Build an SshCredentials object from a plain (JSON-serializable) dict.

    Recognised keys: ``host`` (required), ``port``, ``username``, ``password``,
    ``key_path``, ``key_data`` (raw private-key text), ``key_passphrase``,
    ``connect_timeout``, ``command_timeout``.
    """
    return SshCredentials(
        host=creds["host"],
        port=int(creds.get("port", 22)),
        username=creds.get("username", "root"),
        password=creds.get("password"),
        key_path=creds.get("key_path"),
        key_data=creds.get("key_data"),
        key_passphrase=creds.get("key_passphrase"),
        connect_timeout=float(creds.get("connect_timeout", 15.0)),
        command_timeout=float(creds.get("command_timeout", 20.0)),
    )


def inspect_and_persist(
    db,
    scan_id: str,
    credentials: Dict[str, Any],
    network_ports: Optional[Iterable[Tuple[str, int]]] = None,
    host_id: Optional[str] = None,
    inspect_fn=None,
) -> Dict[str, Any]:
    """Inspect one host and persist the report; return a lightweight summary.

    Parameters
    ----------
    db : discovery_module.db.Database
        Open database handle.
    scan_id : str
        Parent scan UUID the inspection belongs to.
    credentials : dict
        SSH credentials (see :func:`build_credentials`).
    network_ports : iterable of (protocol, port), optional
        Ports the unauthenticated scan already discovered, for correlation.
    host_id : str, optional
        discovery_host id when known.
    inspect_fn : callable, optional
        Injection point for tests. Resolved at call time from the inspector
        module when not provided, so it stays monkeypatch-friendly.
    """
    if inspect_fn is None:
        from .inspector import inspect_host_with_credentials as inspect_fn
    ssh_creds = build_credentials(credentials)
    report = inspect_fn(ssh_creds, network_ports)
    run_id = persist_inspection_report(db, scan_id, report, host_id=host_id)

    return {
        "scan_id": scan_id,
        "ip": report.host,
        "run_id": run_id,
        "reachable": report.reachable,
        "services": len(report.services),
        "error": report.error,
    }
