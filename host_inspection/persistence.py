"""Persistence helper: write a HostInspectionReport into the database.

Keeps all DB-shape knowledge in one place so the Celery task stays thin. The
``db`` argument is a ``discovery_module.db.Database`` instance (PostgreSQL in
production, SQLite in tests) — both expose the same insert methods.
"""
from __future__ import annotations

from typing import Optional

from .models import HostInspectionReport


def persist_inspection_report(
    db,
    scan_id: str,
    report: HostInspectionReport,
    host_id: Optional[str] = None,
) -> str:
    """Persist one inspection report and return the created run id.

    Writes a single ``host_inspection_run`` row plus one
    ``host_inspection_service`` row per discovered service. Services are stored
    even when the host was unreachable is False handled by caller; an
    unreachable report simply has no services.
    """
    run_id = db.insert_host_inspection_run(
        scan_id=scan_id,
        ip_address=report.host,
        reachable=report.reachable,
        host_id=host_id,
        os_name=report.os_name,
        os_version=report.os_version,
        error=report.error,
    )

    for svc in report.services:
        db.insert_host_inspection_service(
            run_id=run_id,
            scan_id=scan_id,
            ip_address=report.host,
            port=svc.port,
            protocol=svc.protocol,
            process_name=svc.process_name,
            binary_path=svc.binary_path,
            exposure=svc.exposure,
            discovered_by_network_scan=svc.discovered_by_network_scan,
            runtimes=[r.to_dict() for r in svc.runtimes],
            config_paths=list(svc.config_paths),
            notes=list(svc.notes),
        )

    return run_id
