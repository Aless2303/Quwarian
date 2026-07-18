"""Celery application configuration.

All settings are read from environment variables so the same code works on
a single-machine dev setup and a multi-node production deployment.

Environment variables
---------------------
CELERY_BROKER_URL : str
    RabbitMQ connection string (default: ``amqp://guest:guest@localhost:5672//``).
CELERY_RESULT_BACKEND : str
    Result backend, typically Redis (default: ``redis://localhost:6379/0``).
CELERY_TASK_TIME_LIMIT : int
    Hard time limit per task in seconds (default: 900 = 15 min).
CELERY_TASK_SOFT_TIME_LIMIT : int
    Soft time limit — raises SoftTimeLimitExceeded (default: 840 = 14 min).
CELERY_WORKER_CONCURRENCY : int
    Number of concurrent worker processes (default: 4).
CELERY_TASK_MAX_RETRIES : int
    Maximum automatic retries for a failed task (default: 2).
CELERY_TASK_RETRY_BACKOFF : int
    Base backoff seconds between retries (default: 30).

Starting a worker
-----------------
    celery -A celery_app worker --loglevel=info --concurrency=4

Starting Flower (monitoring)
----------------------------
    celery -A celery_app flower --port=5555
"""
from __future__ import annotations

import os
from celery import Celery

# ---------------------------------------------------------------------------
# Broker & backend from environment (safe defaults for local dev)
# ---------------------------------------------------------------------------
_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "amqp://guest:guest@localhost:5672//")
_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/0")

app = Celery(
    "quwarian",
    broker=_BROKER_URL,
    backend=_RESULT_BACKEND,
    include=[
        "tasks.scan_tasks",
        "tasks.global_tasks",
    ],
)

# ---------------------------------------------------------------------------
# Celery configuration
# ---------------------------------------------------------------------------
app.conf.update(
    # Serialization — JSON is human-readable and cross-language safe.
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],

    # Timezone
    timezone="UTC",
    enable_utc=True,

    # Task execution limits
    # The hard limit is a safety net only.  Actual scan lifetime is
    # governed by the activity-based timeout in scan_tasks.py which
    # kills tasks that stop making progress (no cipher/port/module
    # completed for ``inactivity_limit`` seconds).
    task_time_limit=int(os.environ.get("CELERY_TASK_TIME_LIMIT", 7200)),
    task_soft_time_limit=int(os.environ.get("CELERY_TASK_SOFT_TIME_LIMIT", 7140)),

    # Retry defaults (individual tasks can override)
    task_default_retry_delay=int(os.environ.get("CELERY_TASK_RETRY_BACKOFF", 30)),
    task_max_retries=int(os.environ.get("CELERY_TASK_MAX_RETRIES", 2)),

    # Worker settings
    worker_concurrency=int(os.environ.get("CELERY_WORKER_CONCURRENCY", 4)),
    worker_prefetch_multiplier=1,  # fair scheduling: take 1 task at a time

    # Results expire after 24 hours
    result_expires=86400,

    # Task routing — keep scan tasks and global tasks on separate queues
    # so lightweight post-scan tasks don't wait behind heavy IP scans.
    task_routes={
        "tasks.scan_tasks.scan_ip_task": {"queue": "scan"},
        "tasks.global_tasks.run_topology_task": {"queue": "global"},
        "tasks.global_tasks.run_crypto_analysis_task": {"queue": "global"},
    },

    # Default queue for tasks without explicit routing
    task_default_queue="scan",

    # Late ack: mark task as acknowledged only AFTER it finishes.
    # If a worker crashes mid-task, RabbitMQ re-delivers to another worker.
    task_acks_late=True,
    task_reject_on_worker_lost=True,
)
