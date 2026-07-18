"""Activity-based timeout for long-running scan tasks.

Instead of a fixed wall-clock deadline, this module provides an
**inactivity timeout**: the task is killed only when it stops making
progress.  Every time meaningful work completes (a cipher discovered,
a port finished, a module done) the caller invokes :meth:`tick` which
resets the inactivity countdown.

Usage
-----
    timer = ActivityTimeout(inactivity_limit=300)  # 5 min of silence → die
    timer.start()
    try:
        for port in ports:
            timer.check()         # raises if idle too long
            do_work(port)
            timer.tick()          # "I'm alive, reset the clock"
    finally:
        timer.cancel()

Or as a context manager::

    with ActivityTimeout(inactivity_limit=300) as timer:
        for port in ports:
            timer.check()
            do_work(port)
            timer.tick()

The :meth:`check` call inspects elapsed time since the last tick and
raises :class:`ActivityTimeoutError` immediately if the limit is
exceeded.  A background watchdog thread also sets a flag so that
cooperative code (thread pools, subprocess waits) can poll ``timer.expired``.

Design goals
------------
* Generic — no Celery dependency; works in plain threads too.
* Zero overhead — ``tick()`` is a single timestamp write (no syscalls).
* Safe — the watchdog is a daemon thread; if the main thread exits
  normally the watchdog dies automatically.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Optional

log = logging.getLogger(__name__)

__all__ = ["ActivityTimeout", "ActivityTimeoutError"]


class ActivityTimeoutError(Exception):
    """Raised when inactivity limit is exceeded."""

    def __init__(self, idle_seconds: float = 0.0, limit: float = 0.0):
        self.idle_seconds = idle_seconds
        self.limit = limit
        super().__init__(
            f"No progress for {idle_seconds:.1f}s (limit {limit:.0f}s)"
        )


class ActivityTimeout:
    """Watchdog that expires after prolonged inactivity.

    Parameters
    ----------
    inactivity_limit : float
        Maximum seconds allowed without a :meth:`tick` call.
    check_interval : float
        How often the background watchdog sets the expired flag.
        Default 5 s is a good trade-off.
    """

    def __init__(
        self,
        inactivity_limit: float = 300.0,
        check_interval: float = 5.0,
    ):
        self._limit = inactivity_limit
        self._interval = check_interval
        self._last_tick: float = 0.0
        self._stop_event = threading.Event()
        self._expired_event = threading.Event()
        self._watchdog: Optional[threading.Thread] = None
        self._fired = False
        self._total_ticks = 0

    # ── public API ──────────────────────────────────────────────────────

    def start(self) -> "ActivityTimeout":
        """Begin monitoring.  Call once before the work starts."""
        self._last_tick = time.monotonic()
        self._stop_event.clear()
        self._expired_event.clear()
        self._fired = False
        self._total_ticks = 0
        self._watchdog = threading.Thread(
            target=self._watchdog_loop,
            name="activity-timeout-watchdog",
            daemon=True,
        )
        self._watchdog.start()
        log.debug(
            "ActivityTimeout started: limit=%.0fs, interval=%.1fs",
            self._limit, self._interval,
        )
        return self

    def tick(self, description: str = "") -> None:
        """Signal that progress was made — resets the inactivity clock.

        This is extremely cheap (one timestamp write) and should be called
        liberally: after every cipher, every port, every module, etc.

        Also raises :class:`ActivityTimeoutError` if the watchdog has
        already marked us as expired (cooperative check on tick).
        """
        self._last_tick = time.monotonic()
        self._total_ticks += 1
        if description:
            log.debug("ActivityTimeout tick #%d: %s", self._total_ticks, description)
        # Cooperative: if watchdog already flagged us, raise now
        if self._expired_event.is_set():
            raise ActivityTimeoutError(self.idle_seconds, self._limit)

    def check(self) -> None:
        """Explicitly check whether inactivity limit has been exceeded.

        Call this at natural loop boundaries (before starting a new port,
        a new cipher, etc.) so that the timeout is enforced even when
        ``tick()`` isn't called in the hot path.
        """
        if self._expired_event.is_set():
            raise ActivityTimeoutError(self.idle_seconds, self._limit)
        idle = time.monotonic() - self._last_tick
        if idle >= self._limit:
            self._fired = True
            self._expired_event.set()
            raise ActivityTimeoutError(idle, self._limit)

    def cancel(self) -> None:
        """Stop the watchdog.  Idempotent."""
        self._stop_event.set()
        if self._watchdog is not None and self._watchdog.is_alive():
            self._watchdog.join(timeout=2.0)
        self._watchdog = None

    @property
    def fired(self) -> bool:
        """True if the timeout was triggered."""
        return self._fired

    @property
    def expired(self) -> bool:
        """True if the expired flag is set (thread-safe poll)."""
        return self._expired_event.is_set()

    @property
    def total_ticks(self) -> int:
        """Total number of tick() calls made."""
        return self._total_ticks

    @property
    def idle_seconds(self) -> float:
        """Seconds since the last tick (or start)."""
        return time.monotonic() - self._last_tick

    # ── context manager ─────────────────────────────────────────────────

    def __enter__(self) -> "ActivityTimeout":
        return self.start()

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.cancel()
        # Don't suppress exceptions
        return False

    # ── internals ───────────────────────────────────────────────────────

    def _watchdog_loop(self) -> None:
        """Background loop: wake up periodically and set expired flag."""
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=self._interval)
            if self._stop_event.is_set():
                return

            idle = time.monotonic() - self._last_tick
            if idle >= self._limit:
                self._fired = True
                self._expired_event.set()
                log.warning(
                    "ActivityTimeout FIRED: idle %.1fs >= limit %.0fs "
                    "(ticks=%d)",
                    idle, self._limit, self._total_ticks,
                )
                return  # watchdog exits after firing
