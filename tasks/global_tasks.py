"""Celery tasks: post-scan global operations (topology + crypto analysis).

These tasks run ONCE after all per-IP scan tasks have completed.
They operate on the aggregated data in PostgreSQL.
"""
from __future__ import annotations

import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from celery_app import app
from discovery_module.db import database_from_env_configured
from scripts.run_full_scan import run_topology, run_crypto_analysis

logger = logging.getLogger(__name__)


@app.task(
    bind=True,
    name="tasks.global_tasks.run_topology_task",
    max_retries=1,
    default_retry_delay=10,
    acks_late=True,
    track_started=True,
)
def run_topology_task(
    self,
    scan_id: str,
    db_dsn: Optional[str] = None,
) -> Dict[str, Any]:
    """Build topology mapping from scan results in DB.

    Parameters
    ----------
    scan_id : str
        The UUID of the ``discovery_scan`` row.
    db_dsn : str, optional
        PostgreSQL DSN (falls back to env var if not provided).

    Returns
    -------
    dict
        ``{"scan_id": str, "status": "ok"|"error", "duration_s": float}``
    """
    t0 = time.perf_counter()
    db = database_from_env_configured(dsn_override=db_dsn, auto_setup=False)

    try:
        if not db:
            raise RuntimeError("No database connection available for topology task")

        rc = run_topology(db, scan_id)
        duration_s = time.perf_counter() - t0

        status = "ok" if rc == 0 else "error"
        logger.info("run_topology_task: scan_id=%s status=%s duration=%.1fs", scan_id, status, duration_s)

        return {
            "scan_id": scan_id,
            "status": status,
            "duration_s": round(duration_s, 2),
        }

    except Exception as exc:
        duration_s = time.perf_counter() - t0
        logger.error("run_topology_task FAILED: scan_id=%s error=%s", scan_id, exc)
        try:
            raise self.retry(exc=exc)
        except self.MaxRetriesExceededError:
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(exc),
                "duration_s": round(duration_s, 2),
            }
    finally:
        if db:
            try:
                db.close()
            except Exception:
                pass


@app.task(
    bind=True,
    name="tasks.global_tasks.run_crypto_analysis_task",
    max_retries=1,
    default_retry_delay=10,
    acks_late=True,
    track_started=True,
)
def run_crypto_analysis_task(
    self,
    scan_id: str,
    kb_path: Optional[str] = None,
    db_dsn: Optional[str] = None,
) -> Dict[str, Any]:
    """Run crypto analysis on the entire scan and persist findings.

    Parameters
    ----------
    scan_id : str
        The UUID of the ``discovery_scan`` row.
    kb_path : str, optional
        Path to ``knowledge_base_0.json`` (defaults to project root).
    db_dsn : str, optional
        PostgreSQL DSN.

    Returns
    -------
    dict
        ``{"scan_id": str, "run_id": str|None, "total_algorithms": int,
           "worst_severity": str, "status": "ok"|"error", "duration_s": float}``
    """
    t0 = time.perf_counter()
    db = database_from_env_configured(dsn_override=db_dsn, auto_setup=False)

    try:
        if not db:
            raise RuntimeError("No database connection available for crypto analysis task")

        rc = run_crypto_analysis(db, scan_id, kb_path)
        duration_s = time.perf_counter() - t0

        status = "ok" if rc == 0 else "error"
        logger.info(
            "run_crypto_analysis_task: scan_id=%s status=%s duration=%.1fs",
            scan_id, status, duration_s,
        )

        return {
            "scan_id": scan_id,
            "status": status,
            "duration_s": round(duration_s, 2),
        }

    except Exception as exc:
        duration_s = time.perf_counter() - t0
        logger.error("run_crypto_analysis_task FAILED: scan_id=%s error=%s", scan_id, exc)
        try:
            raise self.retry(exc=exc)
        except self.MaxRetriesExceededError:
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(exc),
                "duration_s": round(duration_s, 2),
            }
    finally:
        if db:
            try:
                db.close()
            except Exception:
                pass
