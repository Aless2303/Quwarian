"""Tests for discovery_module.activity_timeout."""
from __future__ import annotations

import time
import unittest

from discovery_module.activity_timeout import ActivityTimeout, ActivityTimeoutError


class TestActivityTimeoutNormalCompletion(unittest.TestCase):
    """Task finishes before inactivity limit — no timeout."""

    def test_completes_without_firing(self):
        timer = ActivityTimeout(inactivity_limit=2.0, check_interval=0.2)
        timer.start()
        try:
            # Simulate quick work with ticks
            for i in range(5):
                time.sleep(0.1)
                timer.tick(f"step-{i}")
        finally:
            timer.cancel()

        self.assertFalse(timer.fired)
        self.assertEqual(timer.total_ticks, 5)

    def test_context_manager(self):
        with ActivityTimeout(inactivity_limit=2.0, check_interval=0.2) as timer:
            timer.tick("work")
            time.sleep(0.05)
            timer.tick("more work")

        self.assertFalse(timer.fired)
        self.assertEqual(timer.total_ticks, 2)


class TestActivityTimeoutFires(unittest.TestCase):
    """Task goes idle → timeout fires on next check/tick."""

    def test_fires_on_check_after_idle(self):
        """If idle for longer than inactivity_limit, check() raises."""
        timer = ActivityTimeout(inactivity_limit=0.2, check_interval=0.05)
        timer.start()
        try:
            # Go idle long enough for the watchdog to set expired flag
            time.sleep(0.5)
            with self.assertRaises(ActivityTimeoutError) as ctx:
                timer.check()
            self.assertGreaterEqual(ctx.exception.idle_seconds, 0.1)
            self.assertTrue(timer.fired)
        finally:
            timer.cancel()

    def test_fires_on_tick_after_idle(self):
        """If idle too long, even tick() raises (cooperative check)."""
        timer = ActivityTimeout(inactivity_limit=0.2, check_interval=0.05)
        timer.start()
        try:
            time.sleep(0.5)
            with self.assertRaises(ActivityTimeoutError):
                timer.tick("too late")
        finally:
            timer.cancel()

    def test_fired_property(self):
        timer = ActivityTimeout(inactivity_limit=5.0)
        self.assertFalse(timer.fired)

    def test_expired_property_set_by_watchdog(self):
        """Watchdog sets the expired event after inactivity."""
        timer = ActivityTimeout(inactivity_limit=0.2, check_interval=0.05)
        timer.start()
        try:
            self.assertFalse(timer.expired)
            time.sleep(0.5)
            self.assertTrue(timer.expired)
            self.assertTrue(timer.fired)
        finally:
            timer.cancel()


class TestActivityTimeoutTickExtends(unittest.TestCase):
    """Ticking keeps the task alive beyond what a fixed timeout would allow."""

    def test_tick_prevents_timeout(self):
        """Total time > inactivity_limit, but ticking prevents firing."""
        timer = ActivityTimeout(inactivity_limit=0.5, check_interval=0.1)
        timer.start()
        try:
            # Run for 1.5s total (3x the limit) but tick every 0.2s
            for _ in range(7):
                time.sleep(0.2)
                timer.tick()
        finally:
            timer.cancel()

        self.assertFalse(timer.fired)
        self.assertEqual(timer.total_ticks, 7)

    def test_tick_then_idle_fires(self):
        """Tick for a while, then go idle → check() raises."""
        timer = ActivityTimeout(inactivity_limit=0.2, check_interval=0.05)
        timer.start()
        try:
            # Active phase
            for _ in range(3):
                time.sleep(0.05)
                timer.tick()
            # Now go idle
            time.sleep(0.5)
            with self.assertRaises(ActivityTimeoutError):
                timer.check()
            self.assertTrue(timer.fired)
            self.assertEqual(timer.total_ticks, 3)
        finally:
            timer.cancel()


class TestActivityTimeoutIdleSeconds(unittest.TestCase):
    """Test the idle_seconds property."""

    def test_idle_seconds_resets_on_tick(self):
        timer = ActivityTimeout(inactivity_limit=10.0)
        timer.start()
        try:
            time.sleep(0.2)
            self.assertGreaterEqual(timer.idle_seconds, 0.15)
            timer.tick()
            self.assertLess(timer.idle_seconds, 0.1)
        finally:
            timer.cancel()


class TestActivityTimeoutCancelIdempotent(unittest.TestCase):
    """Cancel can be called multiple times safely."""

    def test_double_cancel(self):
        timer = ActivityTimeout(inactivity_limit=5.0)
        timer.start()
        timer.cancel()
        timer.cancel()  # should not raise
        self.assertFalse(timer.fired)

    def test_cancel_before_start(self):
        timer = ActivityTimeout(inactivity_limit=5.0)
        timer.cancel()  # should not raise


class TestActivityTimeoutDescription(unittest.TestCase):
    """Tick descriptions are logged but don't affect behaviour."""

    def test_tick_with_description(self):
        with ActivityTimeout(inactivity_limit=2.0, check_interval=0.5) as timer:
            timer.tick("cipher AES-256-GCM found on port 443")
            timer.tick("version TLSv1.3 done")
            timer.tick("")  # empty description
        self.assertEqual(timer.total_ticks, 3)


class TestActivityTimeoutCheckWithoutWatchdog(unittest.TestCase):
    """check() works even without the background watchdog having fired."""

    def test_check_detects_idle_directly(self):
        """check() can detect idle even if watchdog hasn't woken yet."""
        # Very long check_interval means watchdog won't fire
        timer = ActivityTimeout(inactivity_limit=0.1, check_interval=999.0)
        timer.start()
        try:
            time.sleep(0.3)
            with self.assertRaises(ActivityTimeoutError):
                timer.check()
        finally:
            timer.cancel()


if __name__ == "__main__":
    unittest.main()
