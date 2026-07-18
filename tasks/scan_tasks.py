"""Celery task: scan a single IP through the full discovery pipeline.

This task wraps the existing ``scan_single_ip`` and ``persist_results``
functions from ``scripts/run_full_scan.py`` so that each IP scan becomes
an independent, distributable unit of work.

The task receives plain JSON-serializable arguments (no argparse.Namespace,
no dataclasses) and reconstructs the objects it needs on the worker side.

Activity-based timeout
----------------------
Instead of a fixed wall-clock limit, each task uses an
:class:`~discovery_module.activity_timeout.ActivityTimeout` watchdog.
As long as the scan keeps making progress (ciphers discovered, ports
finished, modules completed), the watchdog resets.  Only when the task
goes idle for ``inactivity_limit`` seconds (default 300 = 5 min) does it
get killed — and even then, partial results are persisted first.
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is importable on worker processes
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from celery_app import app
from discovery_module.activity_timeout import ActivityTimeout, ActivityTimeoutError
from discovery_module.db import database_from_env_configured
from scripts.run_full_scan import scan_single_ip, persist_results

logger = logging.getLogger(__name__)


@app.task(
    bind=True,
    name="tasks.scan_tasks.credentialed_inspect_task",
    max_retries=1,
    default_retry_delay=15,
    acks_late=True,
    reject_on_worker_lost=True,
    track_started=True,
)
def credentialed_inspect_task(
    self,
    scan_id,
    credentials,
    network_ports=None,
    host_id=None,
    db_dsn=None,
):
    """Run the optional authenticated (credentialed) deep inspection of one host.

    This is the per-host enrichment layer that runs ON TOP of the normal scan.
    It logs into the host over SSH, enumerates services, resolves runtime/library
    versions, and persists the result for later remediation validation.

    Queue routing is decided by the *dispatcher* via ``apply_async(queue=...)``,
    using only the existing two queues:
      - dispatched at scan start (upfront IP + credentials) -> ``scan`` queue
      - dispatched after a finished scan (per-IP enrichment) -> ``global`` queue

    Parameters
    ----------
    scan_id : str
        Parent scan UUID.
    credentials : dict
        SSH credentials (host, port, username, password/key_path, ...). NOTE:
        credentials transit the broker; intended for internal management networks.
    network_ports : list[list[str, int]], optional
        (protocol, port) pairs the unauthenticated scan already found.
    host_id : str, optional
        discovery_host id when known.
    db_dsn : str, optional
        PostgreSQL DSN; falls back to environment configuration.
    """
    # Local import keeps the heavy host_inspection package off the hot scan path.
    from host_inspection.runner import inspect_and_persist

    db = database_from_env_configured(dsn_override=db_dsn, auto_setup=False)
    normalized_ports = [
        (str(p[0]), int(p[1])) for p in (network_ports or []) if p and len(p) == 2
    ]
    try:
        if not db:
            raise RuntimeError("No database connection available for inspection task")
        summary = inspect_and_persist(
            db, scan_id, credentials, normalized_ports, host_id=host_id
        )
        logger.info(
            "credentialed_inspect_task: ip=%s reachable=%s services=%d",
            summary.get("ip"), summary.get("reachable"), summary.get("services", 0),
        )
        return summary
    except Exception as exc:
        logger.error("credentialed_inspect_task FAILED: scan_id=%s error=%s", scan_id, exc)
        try:
            raise self.retry(exc=exc)
        except self.MaxRetriesExceededError:
            return {"scan_id": scan_id, "reachable": False, "error": str(exc)}
    finally:
        if db:
            try:
                db.close()
            except Exception:
                pass

# Default: kill the task if no progress for 5 minutes.
# Configurable via args_dict["activity_inactivity_limit"].
_DEFAULT_INACTIVITY_LIMIT = 300.0


def _dict_to_namespace(d: Dict[str, Any]) -> argparse.Namespace:
    """Convert a JSON-serializable dict back to an argparse.Namespace.

    This is the inverse of ``_namespace_to_dict`` used by the orchestrator.
    """
    return argparse.Namespace(**d)


@app.task(
    bind=True,
    name="tasks.scan_tasks.scan_ip_task",
    max_retries=2,
    default_retry_delay=30,
    acks_late=True,
    reject_on_worker_lost=True,
    track_started=True,
)
def scan_ip_task(
    self,
    ip: str,
    modules: List[str],
    args_dict: Dict[str, Any],
    scan_id: str,
    db_dsn: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute the full scan pipeline for a single IP and persist results.

    Parameters
    ----------
    ip : str
        Target IP address to scan.
    modules : list[str]
        Module names to run (e.g. ``["tcp", "ssh", "tls", ...]``).
    args_dict : dict
        All scan arguments as a plain dict (converted from argparse.Namespace
        on the orchestrator side). JSON-serializable.
    scan_id : str
        The UUID of the parent ``discovery_scan`` row (created by orchestrator).
    db_dsn : str, optional
        PostgreSQL DSN. If not provided, falls back to environment variable
        ``QUWARIAN_DB_DSN`` / ``DATABASE_URL``.

    Returns
    -------
    dict
        ``{"ip": str, "open_ports": list[int], "errors": int, "duration_s": float}``
        Lightweight summary (NOT the full scan report — that's in the DB).
    """
    t0 = time.perf_counter()
    args = _dict_to_namespace(args_dict)

    inactivity_limit = float(
        args_dict.get("activity_inactivity_limit", _DEFAULT_INACTIVITY_LIMIT)
    )

    # Reconstruct DB connection on this worker process
    db = database_from_env_configured(
        dsn_override=db_dsn or args_dict.get("db_dsn"),
        auto_setup=not args_dict.get("no_db_auto_setup", False),
    )

    # Cooperative cancellation: if the user already stopped this scan, a task that
    # is only now being picked up from the queue must abort immediately instead of
    # scanning a host for a scan that is no longer wanted.
    if db and scan_id:
        try:
            _row = db.get_scan_by_id(scan_id)
            if _row and _row.get("status") in ("stopped", "cancelled"):
                logger.info("scan_ip_task: scan %s is %s — skipping %s",
                            scan_id, _row.get("status"), ip)
                return {"ip": ip, "open_ports": [], "errors": 0,
                        "duration_s": 0.0, "skipped": "scan_stopped"}
        except Exception:
            pass

    # Write host as alive immediately so the UI reflects it while the task
    # is still running — persist_results will upsert again with full data later.
    if db and scan_id:
        try:
            db.upsert_host(scan_id=scan_id, ip_address=ip, hostname=None, alive=True)
        except Exception as _host_exc:
            logger.warning("pre-upsert host failed for %s: %s", ip, _host_exc)

    scan_results: Optional[dict] = None
    partial = False

    timer = ActivityTimeout(inactivity_limit=inactivity_limit)

    try:
        timer.start()

        # The timer.tick method is passed as on_progress callback into
        # scan_single_ip → _run_tls → TlsAnalysisConfig.on_progress
        # so every cipher probe, port completion, module finish resets
        # the watchdog clock.
        scan_results = scan_single_ip(
            ip, modules, args,
            on_progress=timer.tick,
        )

        timer.cancel()

        # ── Persist to database ──
        if db and scan_id:
            persist_results(ip, scan_results, modules, args, db, scan_id)
            # Increment live counters immediately so the UI shows progress
            # without waiting for the full scan to complete.
            reports = scan_results.get("reports", {})
            tcp_open = len(scan_results.get("open_ports", []))
            udp_disc = reports.get("udp_discovery")
            udp_open = len(udp_disc.open_ports) if udp_disc else 0
            try:
                db.increment_scan_stats(
                    scan_id,
                    tcp_open_delta=tcp_open,
                    udp_open_delta=udp_open,
                )
            except Exception as _inc_exc:
                logger.warning("increment_scan_stats failed for %s: %s", ip, _inc_exc)

        duration_s = time.perf_counter() - t0
        open_ports = scan_results.get("open_ports", [])
        errors = scan_results.get("errors", 0)

        logger.info(
            "scan_ip_task finished: ip=%s ports=%d errors=%d "
            "duration=%.1fs ticks=%d",
            ip, len(open_ports), errors, duration_s, timer.total_ticks,
        )

        return {
            "ip": ip,
            "open_ports": open_ports,
            "errors": errors,
            "duration_s": round(duration_s, 2),
        }

    except ActivityTimeoutError as exc:
        timer.cancel()
        duration_s = time.perf_counter() - t0
        logger.warning(
            "scan_ip_task ACTIVITY TIMEOUT: ip=%s idle=%.1fs limit=%.0fs "
            "duration=%.1fs ticks=%d — persisting partial results",
            ip, exc.idle_seconds, exc.limit, duration_s, timer.total_ticks,
        )
        # Persist whatever we have so far — partial data is better than none
        if db and scan_id and scan_results:
            try:
                persist_results(ip, scan_results, modules, args, db, scan_id)
                partial = True
                logger.info("  → partial results persisted for %s", ip)
                reports = scan_results.get("reports", {})
                tcp_open = len(scan_results.get("open_ports", []))
                udp_disc = reports.get("udp_discovery")
                udp_open = len(udp_disc.open_ports) if udp_disc else 0
                db.increment_scan_stats(scan_id, tcp_open_delta=tcp_open, udp_open_delta=udp_open)
            except Exception as persist_exc:
                logger.error("  → failed to persist partial results: %s", persist_exc)

        return {
            "ip": ip,
            "open_ports": scan_results.get("open_ports", []) if scan_results else [],
            "errors": 1,
            "duration_s": round(duration_s, 2),
            "error": f"activity timeout: {exc}",
            "partial": partial,
        }

    except Exception as exc:
        timer.cancel()
        duration_s = time.perf_counter() - t0
        logger.error("scan_ip_task FAILED: ip=%s error=%s duration=%.1fs", ip, exc, duration_s)
        # Retry on transient failures (network hiccups, DB connection reset)
        try:
            raise self.retry(exc=exc)
        except self.MaxRetriesExceededError:
            # All retries exhausted — return error summary
            return {
                "ip": ip,
                "open_ports": [],
                "errors": 1,
                "duration_s": round(duration_s, 2),
                "error": str(exc),
            }
    finally:
        timer.cancel()  # idempotent — ensure watchdog is always stopped
        if db:
            try:
                db.close()
            except Exception:
                pass
