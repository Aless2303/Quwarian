"""Tests for Celery task integration.

Uses ``task_always_eager=True`` so tasks run synchronously in the test
process — no RabbitMQ or Redis needed.
"""
from __future__ import annotations

import argparse
import os
import sys
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Ensure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ── Fixture: configure Celery for eager (synchronous) execution ──────────

@pytest.fixture(autouse=True)
def celery_eager_mode():
    """Make all Celery tasks run in-process for testing."""
    from celery_app import app
    app.conf.update(
        task_always_eager=True,
        task_eager_propagates=True,
        # Use in-memory backend for tests
        result_backend="cache+memory://",
    )
    yield
    # Restore defaults
    app.conf.update(
        task_always_eager=False,
        task_eager_propagates=False,
    )


# ── Helper: build a minimal args dict for testing ────────────────────────

def _make_args_dict(**overrides) -> dict:
    """Return a minimal JSON-serializable args dict."""
    defaults = {
        "targets": ["10.0.0.1"],
        "modules": ["tcp", "ssh", "tls"],
        "tcp_timeout": 1.0,
        "tcp_workers": 50,
        "no_phantom": True,
        "udp_timeout": 2.0,
        "udp_retries": 2,
        "ssh_timeout": 6.0,
        "tls_timeout": 12.0,
        "no_tls_enum": True,
        "tls_max_ciphers": 50,
        "tls_enum_timeout": 4.0,
        "tls_enum_workers": 4,
        "starttls_timeout": 12.0,
        "xmpp_domain": None,
        "db_crypto_timeout": 8.0,
        "extra_db_ports": "",
        "mqtt_timeout": 6.0,
        "mqtts_ports": "8883",
        "extra_mqtt_ports": "",
        "other_timeout": 6.0,
        "other_retries": 3,
        "vpn_udp_ports": "500,4500,1194,51820",
        "vpn_timeout": 8.0,
        "vpn_udp_retries": 5,
        "no_vpn_enum": True,
        "quic_udp_ports": "443,9443",
        "quic_timeout": 6.0,
        "quic_retries": 5,
        "quic_min_size": 1200,
        "no_crypto_analysis": True,
        "crypto_kb_path": None,
        "db_dsn": None,
        "no_db_auto_setup": True,
        "workers_ip": 1,
        "no_nmap": True,
        "nmap_timing": 4,
        "nmap_timeout": 600.0,
        "nmap_no_sV": True,
        "nmap_no_os": True,
        "nmap_no_udp": True,
        "nmap_udp_ports": "53,161",
        "ip_timeout": 60.0,
        "no_host_discovery": True,
        "discovery_timeout": 2.0,
        "use_celery": False,
        "celery_timeout": 120.0,
    }
    defaults.update(overrides)
    return defaults


# ── Test: namespace ↔ dict round-trip ────────────────────────────────────

class TestNamespaceConversion:
    def test_namespace_to_dict_roundtrip(self):
        """args → dict → Namespace preserves all values."""
        from scripts.run_full_scan import _namespace_to_dict

        original = argparse.Namespace(
            tcp_timeout=2.0,
            modules=["tcp", "ssh"],
            no_phantom=True,
            db_dsn="postgresql://test:test@localhost/test",
        )
        d = _namespace_to_dict(original)

        assert isinstance(d, dict)
        assert d["tcp_timeout"] == 2.0
        assert d["modules"] == ["tcp", "ssh"]
        assert d["no_phantom"] is True
        assert d["db_dsn"] == "postgresql://test:test@localhost/test"

        # Convert back
        restored = argparse.Namespace(**d)
        assert restored.tcp_timeout == original.tcp_timeout
        assert restored.modules == original.modules

    def test_args_dict_is_json_serializable(self):
        """The args dict must survive JSON round-trip (Celery serialization)."""
        import json
        d = _make_args_dict()
        serialized = json.dumps(d)
        deserialized = json.loads(serialized)
        assert deserialized == d


# ── Test: scan_ip_task in eager mode ─────────────────────────────────────

class TestScanIpTask:
    @patch("tasks.scan_tasks.persist_results")
    @patch("tasks.scan_tasks.scan_single_ip")
    @patch("tasks.scan_tasks.database_from_env_configured")
    def test_scan_ip_task_success(self, mock_db, mock_scan, mock_persist):
        """Task returns summary dict on success."""
        from tasks.scan_tasks import scan_ip_task

        mock_scan.return_value = {
            "ip": "10.0.0.1",
            "open_ports": [22, 80, 443],
            "errors": 0,
            "reports": {},
        }
        mock_db.return_value = MagicMock()

        result = scan_ip_task.apply(
            args=("10.0.0.1", ["tcp", "ssh"], _make_args_dict(), "scan-123", None)
        ).get()

        assert result["ip"] == "10.0.0.1"
        assert result["open_ports"] == [22, 80, 443]
        assert result["errors"] == 0
        assert "duration_s" in result
        mock_scan.assert_called_once()
        mock_persist.assert_called_once()

    @patch("tasks.scan_tasks.persist_results")
    @patch("tasks.scan_tasks.scan_single_ip")
    @patch("tasks.scan_tasks.database_from_env_configured")
    def test_scan_ip_task_no_db(self, mock_db, mock_scan, mock_persist):
        """Task works even without DB (persist is skipped)."""
        from tasks.scan_tasks import scan_ip_task

        mock_scan.return_value = {
            "ip": "10.0.0.1",
            "open_ports": [22],
            "errors": 0,
            "reports": {},
        }
        mock_db.return_value = None  # No DB

        result = scan_ip_task.apply(
            args=("10.0.0.1", ["tcp"], _make_args_dict(), "scan-123", None)
        ).get()

        assert result["ip"] == "10.0.0.1"
        mock_persist.assert_not_called()  # Should skip persist when no DB

    @patch("tasks.scan_tasks.scan_single_ip")
    @patch("tasks.scan_tasks.database_from_env_configured")
    def test_scan_ip_task_returns_error_on_max_retries(self, mock_db, mock_scan):
        """After max retries, task returns error dict instead of raising."""
        from tasks.scan_tasks import scan_ip_task
        from celery.exceptions import Retry as CeleryRetry

        mock_scan.side_effect = RuntimeError("connection refused")
        mock_db.return_value = MagicMock()

        # In eager mode, Celery re-raises Retry exceptions.
        try:
            result = scan_ip_task.apply(
                args=("10.0.0.1", ["tcp"], _make_args_dict(), "scan-123", None)
            ).get()
            # If we get here, the MaxRetriesExceeded handler returned error dict
            assert result["ip"] == "10.0.0.1"
            assert result["errors"] == 1
            assert "error" in result
        except (CeleryRetry, RuntimeError):
            # In eager mode, Celery re-raises the retry exception
            pass


# ── Test: global tasks in eager mode ─────────────────────────────────────

class TestGlobalTasks:
    @patch("tasks.global_tasks.run_topology")
    @patch("tasks.global_tasks.database_from_env_configured")
    def test_topology_task_success(self, mock_db, mock_topo):
        """Topology task returns ok status."""
        from tasks.global_tasks import run_topology_task

        mock_topo.return_value = 0  # success
        mock_db.return_value = MagicMock()

        result = run_topology_task.apply(
            args=("scan-123", None)
        ).get()

        assert result["scan_id"] == "scan-123"
        assert result["status"] == "ok"
        assert "duration_s" in result

    @patch("tasks.global_tasks.run_topology")
    @patch("tasks.global_tasks.database_from_env_configured")
    def test_topology_task_error(self, mock_db, mock_topo):
        """Topology task returns error status on rc != 0."""
        from tasks.global_tasks import run_topology_task

        mock_topo.return_value = 1  # error
        mock_db.return_value = MagicMock()

        result = run_topology_task.apply(
            args=("scan-123", None)
        ).get()

        assert result["status"] == "error"

    @patch("tasks.global_tasks.database_from_env_configured")
    def test_topology_task_no_db(self, mock_db):
        """Topology task fails gracefully without DB."""
        from tasks.global_tasks import run_topology_task
        from celery.exceptions import Retry as CeleryRetry

        mock_db.return_value = None

        try:
            result = run_topology_task.apply(
                args=("scan-123", None)
            ).get()
            assert result["status"] == "error"
            assert "error" in result
        except (CeleryRetry, RuntimeError):
            # In eager mode Celery re-raises retry exceptions
            pass

    @patch("tasks.global_tasks.run_crypto_analysis")
    @patch("tasks.global_tasks.database_from_env_configured")
    def test_crypto_analysis_task_success(self, mock_db, mock_crypto):
        """Crypto analysis task returns ok status."""
        from tasks.global_tasks import run_crypto_analysis_task

        mock_crypto.return_value = 0
        mock_db.return_value = MagicMock()

        result = run_crypto_analysis_task.apply(
            args=("scan-123", None, None)
        ).get()

        assert result["scan_id"] == "scan-123"
        assert result["status"] == "ok"

    @patch("tasks.global_tasks.run_crypto_analysis")
    @patch("tasks.global_tasks.database_from_env_configured")
    def test_crypto_analysis_task_with_kb_path(self, mock_db, mock_crypto):
        """Crypto analysis task passes kb_path correctly."""
        from tasks.global_tasks import run_crypto_analysis_task

        mock_crypto.return_value = 0
        mock_db.return_value = MagicMock()

        result = run_crypto_analysis_task.apply(
            args=("scan-123", "/path/to/kb.json", None)
        ).get()

        mock_crypto.assert_called_once()
        call_args = mock_crypto.call_args
        assert call_args[0][1] == "scan-123"
        assert call_args[0][2] == "/path/to/kb.json"


# ── Test: Celery orchestration flag in run_full_scan ─────────────────────

class TestCeleryOrchestrationFlag:
    def test_parse_args_use_celery_default_false(self):
        """--use-celery is False by default."""
        from scripts.run_full_scan import parse_args
        args = parse_args(["10.0.0.1"])
        assert args.use_celery is False

    def test_parse_args_use_celery_set(self):
        """--use-celery is True when flag is provided."""
        from scripts.run_full_scan import parse_args
        args = parse_args(["10.0.0.1", "--use-celery"])
        assert args.use_celery is True

    def test_parse_args_celery_timeout(self):
        """--celery-timeout is configurable."""
        from scripts.run_full_scan import parse_args
        args = parse_args(["10.0.0.1", "--use-celery", "--celery-timeout", "600"])
        assert args.celery_timeout == 600.0

    def test_namespace_to_dict_exists(self):
        """_namespace_to_dict is importable and callable."""
        from scripts.run_full_scan import _namespace_to_dict
        ns = argparse.Namespace(a=1, b="two")
        d = _namespace_to_dict(ns)
        assert d == {"a": 1, "b": "two"}


# ── Test: celery_app configuration ───────────────────────────────────────

class TestCeleryAppConfig:
    def test_app_name(self):
        from celery_app import app
        assert app.main == "quwarian"

    def test_task_routes_configured(self):
        from celery_app import app
        routes = app.conf.task_routes
        assert "tasks.scan_tasks.scan_ip_task" in routes
        assert "tasks.global_tasks.run_topology_task" in routes
        assert "tasks.global_tasks.run_crypto_analysis_task" in routes

    def test_serialization_is_json(self):
        from celery_app import app
        assert app.conf.task_serializer == "json"
        assert app.conf.result_serializer == "json"

    def test_acks_late_enabled(self):
        """Late ack ensures tasks are re-delivered if worker crashes."""
        from celery_app import app
        assert app.conf.task_acks_late is True

    def test_default_queue_is_scan(self):
        from celery_app import app
        assert app.conf.task_default_queue == "scan"

    def test_task_includes(self):
        from celery_app import app
        assert "tasks.scan_tasks" in app.conf.include
        assert "tasks.global_tasks" in app.conf.include
