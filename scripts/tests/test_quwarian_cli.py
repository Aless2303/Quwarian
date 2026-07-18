"""Tests for quwarian.py interactive CLI helpers.

These tests cover the non-interactive parts (health-check helpers, parameter
building, defaults) without requiring a running database or message broker.
"""
from __future__ import annotations

import argparse
import importlib
import os
import sys
import types
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ---------------------------------------------------------------------------
# Lazy import helper – rich / questionary may not be available in every CI
# environment, so we stub them if missing.
# ---------------------------------------------------------------------------

def _ensure_rich_stub():
    """If rich is not installed, create a minimal stub so quwarian.py imports."""
    try:
        import rich  # noqa: F401
    except ImportError:
        # Build a lightweight stub module tree
        rich_mod = types.ModuleType("rich")
        rich_mod.box = types.ModuleType("rich.box")
        for attr in ("ROUNDED", "SIMPLE_HEAVY", "SIMPLE"):
            setattr(rich_mod.box, attr, None)
        sys.modules["rich"] = rich_mod
        sys.modules["rich.box"] = rich_mod.box

        for sub in ("console", "panel", "table", "text", "columns"):
            m = types.ModuleType(f"rich.{sub}")
            # Create dummy classes
            cls = type(sub.title(), (), {"__init__": lambda self, *a, **kw: None})
            setattr(m, sub.title(), cls)
            sys.modules[f"rich.{sub}"] = m
            setattr(rich_mod, sub, m)

        # Console needs .print and .clear
        console_cls = type("Console", (), {
            "__init__": lambda self, *a, **kw: None,
            "print": lambda self, *a, **kw: None,
            "clear": lambda self, *a, **kw: None,
        })
        sys.modules["rich.console"].Console = console_cls


def _ensure_questionary_stub():
    """If questionary is not installed, create a minimal stub."""
    try:
        import questionary  # noqa: F401
    except ImportError:
        q = types.ModuleType("questionary")
        q.Style = lambda *a, **kw: None
        q.text = lambda *a, **kw: MagicMock(ask=lambda: "")
        q.select = lambda *a, **kw: MagicMock(ask=lambda: "")
        q.confirm = lambda *a, **kw: MagicMock(ask=lambda: True)
        q.checkbox = lambda *a, **kw: MagicMock(ask=lambda: [])
        q.autocomplete = lambda *a, **kw: MagicMock(ask=lambda: "")
        q.press_any_key_to_continue = lambda *a, **kw: MagicMock(ask=lambda: None)
        sys.modules["questionary"] = q


_ensure_rich_stub()
_ensure_questionary_stub()

# Now import the module under test
import quwarian  # noqa: E402


# ═══════════════════════════════════════════════════════════════════════════
# TESTS: SCAN_DEFAULTS
# ═══════════════════════════════════════════════════════════════════════════

class TestScanDefaults:
    """Verify the SCAN_DEFAULTS dict has all expected keys and sane values."""

    def test_defaults_is_dict(self):
        assert isinstance(quwarian.SCAN_DEFAULTS, dict)

    def test_workers_ip(self):
        assert quwarian.SCAN_DEFAULTS["workers_ip"] == 6

    def test_tcp_workers(self):
        assert quwarian.SCAN_DEFAULTS["tcp_workers"] == 200

    def test_vpn_timeout(self):
        assert quwarian.SCAN_DEFAULTS["vpn_timeout"] == 4.0

    def test_vpn_udp_retries(self):
        assert quwarian.SCAN_DEFAULTS["vpn_udp_retries"] == 2

    def test_quic_timeout(self):
        assert quwarian.SCAN_DEFAULTS["quic_timeout"] == 3.0

    def test_quic_retries(self):
        assert quwarian.SCAN_DEFAULTS["quic_retries"] == 2

    def test_tls_timeout(self):
        assert quwarian.SCAN_DEFAULTS["tls_timeout"] == 6.0

    def test_starttls_timeout(self):
        assert quwarian.SCAN_DEFAULTS["starttls_timeout"] == 6.0

    def test_xmpp_domain(self):
        assert quwarian.SCAN_DEFAULTS["xmpp_domain"] == "quwarian.local"

    def test_tls_enum_timeout(self):
        assert quwarian.SCAN_DEFAULTS["tls_enum_timeout"] == 4.0

    def test_tls_enum_workers(self):
        assert quwarian.SCAN_DEFAULTS["tls_enum_workers"] == 4

    def test_nmap_timeout(self):
        assert quwarian.SCAN_DEFAULTS["nmap_timeout"] == 300.0

    def test_ip_timeout(self):
        assert quwarian.SCAN_DEFAULTS["ip_timeout"] == 3600.0

    def test_use_celery_default(self):
        assert quwarian.SCAN_DEFAULTS["use_celery"] is True

    def test_celery_timeout(self):
        assert quwarian.SCAN_DEFAULTS["celery_timeout"] == 7200.0

    def test_all_keys_present(self):
        """Every flag/value expected by run_full_scan.py should be in defaults."""
        expected_keys = {
            "workers_ip", "tcp_timeout", "tcp_workers", "no_phantom",
            "udp_timeout", "udp_retries", "ssh_timeout", "tls_timeout",
            "no_tls_enum", "tls_max_ciphers", "tls_enum_timeout", "tls_enum_workers",
            "starttls_timeout", "xmpp_domain", "db_crypto_timeout", "extra_db_ports",
            "mqtt_timeout", "mqtts_ports", "extra_mqtt_ports",
            "other_timeout", "other_retries",
            "vpn_udp_ports", "vpn_timeout", "vpn_udp_retries", "no_vpn_enum",
            "quic_udp_ports", "quic_timeout", "quic_retries", "quic_min_size",
            "no_crypto_analysis", "crypto_kb_path",
            "db_dsn", "no_db_auto_setup",
            "no_nmap", "nmap_timing", "nmap_timeout", "nmap_no_sV", "nmap_no_os",
            "nmap_no_udp", "nmap_udp_ports", "ip_timeout",
            "no_host_discovery", "discovery_timeout",
            "use_celery", "celery_timeout",
        }
        assert expected_keys.issubset(set(quwarian.SCAN_DEFAULTS.keys()))


# ═══════════════════════════════════════════════════════════════════════════
# TESTS: _build_cli_args
# ═══════════════════════════════════════════════════════════════════════════

class TestBuildCliArgs:
    """Test that _build_cli_args converts wizard choices into proper argv."""

    def test_basic_targets_and_modules(self):
        args = quwarian._build_cli_args(
            "10.0.10.0/28",
            ["tcp", "ssh"],
            {"use_celery": False},
        )
        assert "10.0.10.0/28" in args
        assert "--modules" in args
        assert "tcp" in args
        assert "ssh" in args

    def test_boolean_flags_included_when_true(self):
        params = dict(quwarian.SCAN_DEFAULTS)
        params["no_phantom"] = True
        params["no_nmap"] = True
        params["use_celery"] = False
        args = quwarian._build_cli_args("10.0.10.1", ["tcp"], params)
        assert "--no-phantom" in args
        assert "--no-nmap" in args
        assert "--use-celery" not in args

    def test_boolean_flags_excluded_when_false(self):
        params = dict(quwarian.SCAN_DEFAULTS)
        params["no_phantom"] = False
        params["no_nmap"] = False
        params["use_celery"] = False
        args = quwarian._build_cli_args("10.0.10.1", ["tcp"], params)
        assert "--no-phantom" not in args
        assert "--no-nmap" not in args

    def test_value_params_included(self):
        params = {
            "tcp_timeout": 2.5,
            "tcp_workers": 100,
            "vpn_timeout": 4.0,
            "use_celery": True,
            "celery_timeout": 600.0,
        }
        args = quwarian._build_cli_args("10.0.10.0/24", ["all"], params)
        # Check flag value pairs
        idx = args.index("--tcp-timeout")
        assert args[idx + 1] == "2.5"
        idx = args.index("--tcp-workers")
        assert args[idx + 1] == "100"
        assert "--use-celery" in args

    def test_none_values_skipped(self):
        params = {"db_dsn": None, "crypto_kb_path": None, "use_celery": False}
        args = quwarian._build_cli_args("10.0.10.1", ["tcp"], params)
        assert "--db-dsn" not in args
        assert "--crypto-kb-path" not in args

    def test_empty_string_values_skipped(self):
        params = {"extra_db_ports": "", "extra_mqtt_ports": "", "use_celery": False}
        args = quwarian._build_cli_args("10.0.10.1", ["tcp"], params)
        assert "--extra-db-ports" not in args
        assert "--extra-mqtt-ports" not in args

    def test_multiple_targets(self):
        args = quwarian._build_cli_args(
            "10.0.10.1 10.0.10.2",
            ["tcp"],
            {"use_celery": False},
        )
        assert "10.0.10.1" in args
        assert "10.0.10.2" in args

    def test_full_defaults_produce_valid_argv(self):
        """The full SCAN_DEFAULTS should produce a parseable argv."""
        from scripts.run_full_scan import parse_args

        params = dict(quwarian.SCAN_DEFAULTS)
        argv = quwarian._build_cli_args("10.0.10.0/28", list(quwarian.ALL_MODULES), params)
        ns = parse_args(argv)
        assert ns.tcp_workers == 200
        assert ns.vpn_timeout == 4.0
        assert ns.use_celery is True


# ═══════════════════════════════════════════════════════════════════════════
# TESTS: Health check helpers
# ═══════════════════════════════════════════════════════════════════════════

class TestHealthChecks:
    """Test individual health-check functions with mocked dependencies."""

    def test_check_python_deps_pass(self):
        ok, msg = quwarian._check_python_deps()
        # psycopg and others should be importable in the test environment
        # (at minimum paramiko + cryptography which are real deps)
        assert isinstance(ok, bool)
        assert isinstance(msg, str)

    @patch.dict("sys.modules", {"psycopg": None})
    def test_check_python_deps_missing(self):
        # Temporarily make psycopg un-importable
        with patch("builtins.__import__", side_effect=lambda name, *a, **kw: (
            (_ for _ in ()).throw(ImportError(name)) if name == "psycopg"
            else importlib.__import__(name, *a, **kw)
        )):
            ok, msg = quwarian._check_python_deps()
            assert not ok
            assert "psycopg" in msg

    def test_check_nmap_returns_tuple(self):
        ok, msg = quwarian._check_nmap()
        assert isinstance(ok, bool)
        assert isinstance(msg, str)

    @patch("shutil.which", return_value=None)
    def test_check_nmap_not_found(self, mock_which):
        ok, msg = quwarian._check_nmap()
        assert not ok
        assert "not found" in msg

    @patch("shutil.which", return_value="/usr/bin/nmap")
    @patch("subprocess.check_output", return_value="Nmap version 7.80\n")
    def test_check_nmap_found(self, mock_output, mock_which):
        ok, msg = quwarian._check_nmap()
        assert ok
        assert "7.80" in msg

    def test_check_rabbitmq_returns_tuple(self):
        ok, msg = quwarian._check_rabbitmq()
        assert isinstance(ok, bool)
        assert isinstance(msg, str)

    def test_check_redis_returns_tuple(self):
        ok, msg = quwarian._check_redis()
        assert isinstance(ok, bool)
        assert isinstance(msg, str)


# ═══════════════════════════════════════════════════════════════════════════
# TESTS: DB helper methods (list_scans, get_scan_by_id, count_hosts_alive)
# ═══════════════════════════════════════════════════════════════════════════

class TestDbHelperMethods:
    """Test that the new DB methods exist and have correct signatures."""

    def test_list_scans_exists(self):
        from discovery_module.db import Database
        assert hasattr(Database, "list_scans")

    def test_get_scan_by_id_exists(self):
        from discovery_module.db import Database
        assert hasattr(Database, "get_scan_by_id")

    def test_count_hosts_alive_exists(self):
        from discovery_module.db import Database
        assert hasattr(Database, "count_hosts_alive")

    def test_list_scans_accepts_limit(self):
        """list_scans should accept an optional limit parameter."""
        import inspect
        from discovery_module.db import Database
        sig = inspect.signature(Database.list_scans)
        params = list(sig.parameters.keys())
        assert "self" in params
        assert "limit" in params

    def test_get_scan_by_id_accepts_scan_id(self):
        import inspect
        from discovery_module.db import Database
        sig = inspect.signature(Database.get_scan_by_id)
        params = list(sig.parameters.keys())
        assert "scan_id" in params

    def test_count_hosts_alive_accepts_scan_id(self):
        import inspect
        from discovery_module.db import Database
        sig = inspect.signature(Database.count_hosts_alive)
        params = list(sig.parameters.keys())
        assert "scan_id" in params


# ═══════════════════════════════════════════════════════════════════════════
# TESTS: BANNER & module-level constants
# ═══════════════════════════════════════════════════════════════════════════

class TestModuleConstants:
    """Verify module-level constants."""

    def test_banner_exists(self):
        assert hasattr(quwarian, "BANNER")
        assert "Cryptographic Posture Assessment" in quwarian.BANNER

    def test_project_root(self):
        assert quwarian.PROJECT_ROOT.exists()
        assert (quwarian.PROJECT_ROOT / "scripts" / "run_full_scan.py").exists()

    def test_all_modules_imported(self):
        # "other" was split into dns/snmp/rdp, and smb was added, in later
        # sessions — keep this in sync with quwarian.ALL_MODULES.
        assert quwarian.ALL_MODULES == [
            "tcp", "udp", "ssh", "tls", "starttls", "db_crypto", "mqtt",
            "dns", "snmp", "rdp", "vpn", "quic", "smb", "certificate",
            "topology", "crypto_analysis",
        ]
