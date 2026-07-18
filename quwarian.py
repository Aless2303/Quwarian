#!/usr/bin/env python3
"""Quwarian — Interactive CLI for Cryptographic Posture Assessment.

An interactive, menu-driven interface that wraps every capability of the
scanning framework:

  • NEW SCAN        – configure and launch a scan (local threads or Celery)
  • ACTIVE SCANS    – monitor running scans, view progress, stop scans
  • PREVIOUS SCANS  – browse past scans, view details, generate reports
  • KNOWLEDGE BASE  – browse and search KB entries by name/type/severity
  • EXIT            – quit the CLI

All heavy scans run non-blocking (via Celery or ``nohup``), so the user
can return to the main menu while the scan executes in the background.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import textwrap
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Ensure project root is on sys.path so imports work regardless of cwd.
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# ---------------------------------------------------------------------------
# Auto-install missing dependencies before importing them.
# ---------------------------------------------------------------------------

def _ensure_package(import_name: str, pip_name: str) -> None:
    """Import *import_name*; if missing, tell the user how to install it.

    We deliberately do NOT auto ``pip install`` at import time: Quwarian is
    meant to run reproducibly and offline, so silently reaching out to PyPI
    would be a surprising side effect (and fails on air-gapped hosts).
    """
    try:
        __import__(import_name)
    except ImportError:
        print(
            f"[ERROR] Missing required package '{pip_name}'.\n"
            f"        Install the dependencies first:\n"
            f"            pip install -r requirements.txt\n"
            f"        (or just this one:  pip install '{pip_name}')",
            file=sys.stderr,
        )
        sys.exit(1)

_ensure_package("rich", "rich>=13.7.0")
_ensure_package("questionary", "questionary>=2.0.0")

# ---------------------------------------------------------------------------
# Third-party imports (rich + questionary) — guaranteed available now.
# ---------------------------------------------------------------------------
from rich.console import Console  # noqa: E402
from rich.panel import Panel  # noqa: E402
from rich.table import Table  # noqa: E402
from rich.text import Text  # noqa: E402
from rich.columns import Columns  # noqa: E402
from rich import box  # noqa: E402

import questionary  # noqa: E402
from questionary import Style as QStyle  # noqa: E402

# ---------------------------------------------------------------------------
# Internal imports (lazy – only after project root is on path)
# ---------------------------------------------------------------------------
from scripts.run_full_scan import ALL_MODULES, expand_targets  # noqa: E402

console = Console()

# Questionary styling
Q_STYLE = QStyle(
    [
        ("qmark", "fg:cyan bold"),
        ("question", "fg:white bold"),
        ("answer", "fg:green bold"),
        ("pointer", "fg:cyan bold"),
        ("highlighted", "fg:cyan bold"),
        ("selected", "fg:green"),
        ("separator", "fg:white"),
        ("instruction", "fg:white"),
    ]
)

# ═══════════════════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════════════════

BANNER = r"""
[bold cyan]
  ██████  ██    ██ ██     ██  █████  ██████  ██  █████  ███    ██
 ██    ██ ██    ██ ██     ██ ██   ██ ██   ██ ██ ██   ██ ████   ██
 ██    ██ ██    ██ ██  █  ██ ███████ ██████  ██ ███████ ██ ██  ██
 ██ ▄▄ ██ ██    ██ ██ ███ ██ ██   ██ ██   ██ ██ ██   ██ ██  ██ ██
  ██████   ██████   ███ ███  ██   ██ ██   ██ ██ ██   ██ ██   ████
     ▀▀
[/bold cyan]
[dim]Cryptographic Posture Assessment Framework[/dim]
"""

# ═══════════════════════════════════════════════════════════════════════════
# HEALTH CHECKS
# ═══════════════════════════════════════════════════════════════════════════

def _check_python_deps() -> tuple[bool, str]:
    """Verify critical Python packages are importable."""
    missing: list[str] = []
    for mod in ("psycopg", "paramiko", "cryptography", "redis", "celery"):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        return False, f"Missing packages: {', '.join(missing)}"
    return True, "All critical packages available"


def _check_postgresql() -> tuple[bool, str]:
    """Test connectivity to PostgreSQL."""
    try:
        from discovery_module.db import database_from_env_configured

        # Use auto_setup=True so the default DSN is built when no env var is set.
        # This won't install Postgres — it just constructs the connection string.
        db = database_from_env_configured(auto_setup=True)
        if db is None:
            return False, "No DSN configured (set DISCOVERY_DB_DSN)"
        db.close()
        return True, "Connected"
    except Exception as exc:
        return False, str(exc)[:80]


def _check_rabbitmq() -> tuple[bool, str]:
    """Test connectivity to the RabbitMQ broker."""
    broker = os.environ.get("CELERY_BROKER_URL", "amqp://guest:guest@localhost:5672//")
    # Quick TCP connect to the host:port
    try:
        from urllib.parse import urlparse

        parsed = urlparse(broker)
        host = parsed.hostname or "localhost"
        port = parsed.port or 5672
        sock = socket.create_connection((host, port), timeout=3)
        sock.close()
        return True, f"Reachable ({host}:{port})"
    except Exception as exc:
        return False, f"Cannot reach broker — {exc}"


def _check_redis() -> tuple[bool, str]:
    """Test connectivity to the Redis result backend."""
    backend = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/0")
    try:
        import redis as redis_lib

        r = redis_lib.Redis.from_url(backend, socket_connect_timeout=3)
        r.ping()
        r.close()
        return True, "Reachable"
    except Exception as exc:
        return False, f"Cannot reach Redis — {exc}"


def _check_celery_worker() -> tuple[bool, str]:
    """Detect whether at least one Celery worker is alive."""
    try:
        from celery_app import app as celery_app

        inspector = celery_app.control.inspect(timeout=3)
        pings = inspector.ping()
        if pings:
            names = list(pings.keys())
            return True, f"{len(names)} worker(s): {', '.join(names)}"
        return False, "No workers responded (scan still works locally)"
    except Exception as exc:
        return False, f"Inspect failed — {exc}"


def _check_nmap() -> tuple[bool, str]:
    """Check if nmap is installed."""
    if shutil.which("nmap"):
        try:
            ver = subprocess.check_output(["nmap", "--version"], text=True, timeout=5)
            first = ver.strip().split("\n")[0]
            return True, first
        except Exception:
            return True, "Found on PATH"
    return False, "nmap not found on PATH (parallel engine disabled)"


def run_health_checks() -> bool:
    """Run all startup health checks and display results.

    Returns True if the essential checks (Python deps, PostgreSQL) pass.
    """
    checks = [
        ("Python Dependencies", _check_python_deps),
        ("PostgreSQL Database", _check_postgresql),
        ("RabbitMQ Broker", _check_rabbitmq),
        ("Redis Backend", _check_redis),
        ("Celery Worker(s)", _check_celery_worker),
        ("Nmap", _check_nmap),
    ]

    table = Table(
        title="System Health",
        box=box.ROUNDED,
        title_style="bold white",
        header_style="bold cyan",
    )
    table.add_column("Component", style="white", min_width=22)
    table.add_column("Status", justify="center", min_width=6)
    table.add_column("Details", style="dim")

    essentials_ok = True
    for name, fn in checks:
        ok, detail = fn()
        status = "[bold green]  ✔  [/]" if ok else "[bold red]  ✘  [/]"
        if not ok and name in ("Python Dependencies", "PostgreSQL Database"):
            essentials_ok = False
        table.add_row(name, status, detail)

    console.print()
    console.print(table)
    console.print()

    if not essentials_ok:
        console.print(
            "[bold red]Essential services are unavailable. "
            "Please fix the issues above before continuing.[/]"
        )
    return essentials_ok


# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _get_db():
    """Return a Database instance (or None)."""
    from discovery_module.db import database_from_env_configured

    return database_from_env_configured(auto_setup=True)


def _ask_back(message: str = "Press Enter to go back …"):
    """Pause until the user presses Enter."""
    questionary.press_any_key_to_continue(message, style=Q_STYLE).ask()


def _clear():
    """Clear the terminal."""
    console.clear()


# ═══════════════════════════════════════════════════════════════════════════
# 1) NEW SCAN — parameter wizard
# ═══════════════════════════════════════════════════════════════════════════

# Default parameter values (matching the commonly used scan profile)
SCAN_DEFAULTS: Dict[str, Any] = {
    "workers_ip": 6,
    "tcp_timeout": 3.0,
    "tcp_workers": 200,
    "no_phantom": False,
    "udp_timeout": 2.0,
    "udp_retries": 2,
    "udp_scan_mode": "all",
    "udp_scan_ports": None,
    "udp_scan_timeout": 2.0,
    "udp_scan_workers": 300,
    "udp_scan_retries": 2,
    "udp_scan_max_open_filtered": 500,
    "ssh_timeout": 6.0,
    "tls_timeout": 6.0,
    "no_tls_enum": False,
    "tls_max_ciphers": 50,
    "tls_enum_timeout": 4.0,
    "tls_enum_workers": 4,
    "starttls_timeout": 6.0,
    "xmpp_domain": "quwarian.local",
    "db_crypto_timeout": 8.0,
    "extra_db_ports": "",
    "mqtt_timeout": 6.0,
    "mqtts_ports": "8883",
    "extra_mqtt_ports": "",
    "other_timeout": 6.0,
    "other_retries": 3,
    "snmp_community": "public",
    "vpn_udp_ports": "500,4500,1194,51820",
    "vpn_timeout": 4.0,
    "vpn_udp_retries": 2,
    "no_vpn_enum": False,
    "quic_udp_ports": "443,8080,9443",
    "quic_timeout": 3.0,
    "quic_retries": 2,
    "quic_min_size": 1200,
    "no_crypto_analysis": False,
    "crypto_kb_path": None,
    "db_dsn": None,
    "no_db_auto_setup": False,
    "no_nmap": False,
    "nmap_timing": 4,
    "nmap_timeout": 300.0,
    "nmap_no_sV": False,
    "nmap_no_os": False,
    "nmap_no_udp": False,
    "nmap_udp_ports": "53,67,68,69,123,161,162,443,500,514,1194,1701,4500,5353,51820",
    "ip_timeout": 3600.0,
    "no_host_discovery": False,
    "discovery_timeout": 2.0,
    "use_celery": True,
    "celery_timeout": 7200.0,
    "scope_note": None,
}


def _ask_targets() -> Optional[str]:
    """Prompt user for target specification."""
    raw = questionary.text(
        "Target(s) — IP, CIDR, or range (space-separated):",
        instruction="e.g. 10.0.10.0/28 or 10.0.10.1-10.0.10.5",
        style=Q_STYLE,
    ).ask()
    if raw is None:
        return None
    return raw.strip()


def _ask_modules() -> Optional[List[str]]:
    """Let the user pick scan modules via checkbox."""
    choices = [
        questionary.Choice(m, checked=True)
        for m in ALL_MODULES
    ]
    selected = questionary.checkbox(
        "Select modules to run:",
        choices=choices,
        style=Q_STYLE,
    ).ask()
    return selected


def _ask_scan_name() -> Optional[str]:
    """Prompt for an optional scan name / scope note."""
    raw = questionary.text(
        "Scan Name (optional — press Enter to skip):",
        instruction="e.g. Lab assessment run #4",
        default="",
        style=Q_STYLE,
    ).ask()
    if raw is None:
        return None
    return raw.strip() or None


def _ask_kb_file() -> Optional[str]:
    """Let the user pick a knowledge base file. Returns the path or None (use default)."""
    kb_files = sorted(PROJECT_ROOT.glob("knowledge_base_*.json"), key=lambda p: p.name)
    if not kb_files:
        return None

    choices = [f.name for f in kb_files]
    choices.reverse()  # newest first
    choices.append("(use default / latest)")

    selection = questionary.select(
        "Knowledge Base to use:",
        choices=choices,
        style=Q_STYLE,
    ).ask()

    if selection is None or "default" in selection:
        return None
    return str(PROJECT_ROOT / selection)


def _display_defaults_table(params: Dict[str, Any]) -> None:
    """Show the current scan parameters in a table."""
    table = Table(
        title="Scan Parameters",
        box=box.SIMPLE_HEAVY,
        title_style="bold cyan",
        header_style="bold white",
    )
    table.add_column("Parameter", style="cyan", min_width=22)
    table.add_column("Value", style="green")

    # Group display order
    groups = [
        ("Parallelism", ["workers_ip"]),
        ("TCP Scan", ["tcp_timeout", "tcp_workers", "no_phantom"]),
        ("UDP Scan", ["udp_timeout", "udp_retries",
                      "udp_scan_mode", "udp_scan_ports", "udp_scan_timeout",
                      "udp_scan_workers", "udp_scan_retries", "udp_scan_max_open_filtered"]),
        ("SSH", ["ssh_timeout"]),
        ("TLS", ["tls_timeout", "no_tls_enum", "tls_max_ciphers", "tls_enum_timeout", "tls_enum_workers"]),
        ("STARTTLS", ["starttls_timeout", "xmpp_domain"]),
        ("DB Crypto", ["db_crypto_timeout", "extra_db_ports"]),
        ("MQTT", ["mqtt_timeout", "mqtts_ports", "extra_mqtt_ports"]),
        ("DNS / SNMP / RDP", ["other_timeout", "other_retries", "snmp_community"]),
        ("VPN", ["vpn_udp_ports", "vpn_timeout", "vpn_udp_retries", "no_vpn_enum"]),
        ("QUIC", ["quic_udp_ports", "quic_timeout", "quic_retries", "quic_min_size"]),
        ("Crypto Analysis", ["no_crypto_analysis", "crypto_kb_path"]),
        ("Nmap", ["no_nmap", "nmap_timing", "nmap_timeout", "nmap_no_sV", "nmap_no_os",
                   "nmap_no_udp", "nmap_udp_ports"]),
        ("Per-IP Limit", ["ip_timeout"]),
        ("Discovery", ["no_host_discovery", "discovery_timeout"]),
        ("Celery", ["use_celery", "celery_timeout"]),
        ("Database", ["db_dsn", "no_db_auto_setup"]),
    ]

    for group_name, keys in groups:
        table.add_row(f"[bold]── {group_name} ──", "", style="dim")
        for k in keys:
            val = params.get(k, "—")
            display = str(val) if val is not None else "(auto)"
            table.add_row(f"  {k}", display)

    console.print(table)


def _ask_edit_parameter(params: Dict[str, Any]) -> Dict[str, Any]:
    """Interactive loop to let the user modify individual parameters."""
    while True:
        _display_defaults_table(params)
        console.print()
        action = questionary.select(
            "What would you like to do?",
            choices=[
                "✅  Accept and launch scan",
                "✏️   Edit a parameter",
                "⬅️   Back to main menu",
            ],
            style=Q_STYLE,
        ).ask()

        if action is None or "Back" in action:
            return {}  # signal: go back

        if "Accept" in action:
            return params

        # Edit a parameter
        param_name = questionary.autocomplete(
            "Parameter name:",
            choices=sorted(params.keys()),
            style=Q_STYLE,
        ).ask()
        if param_name is None or param_name not in params:
            console.print("[yellow]Unknown parameter. Try again.[/]")
            continue

        current = params[param_name]
        if isinstance(current, bool):
            new_val = questionary.confirm(
                f"{param_name} (current: {current}):",
                default=current,
                style=Q_STYLE,
            ).ask()
            if new_val is not None:
                params[param_name] = new_val
        elif isinstance(current, int):
            raw = questionary.text(
                f"{param_name} (current: {current}):",
                default=str(current),
                style=Q_STYLE,
            ).ask()
            if raw is not None:
                try:
                    params[param_name] = int(raw)
                except ValueError:
                    console.print("[red]Invalid integer.[/]")
        elif isinstance(current, float):
            raw = questionary.text(
                f"{param_name} (current: {current}):",
                default=str(current),
                style=Q_STYLE,
            ).ask()
            if raw is not None:
                try:
                    params[param_name] = float(raw)
                except ValueError:
                    console.print("[red]Invalid number.[/]")
        else:
            raw = questionary.text(
                f"{param_name} (current: {current or '(none)'}):",
                default=str(current) if current else "",
                style=Q_STYLE,
            ).ask()
            if raw is not None:
                params[param_name] = raw if raw else None


def _build_cli_args(targets: str, modules: List[str], params: Dict[str, Any]) -> List[str]:
    """Convert wizard choices into the argv list that run_full_scan.py expects."""
    argv: List[str] = targets.split()
    argv.extend(["--modules"] + modules)

    flag_map = {
        "no_phantom": "--no-phantom",
        "no_tls_enum": "--no-tls-enum",
        "no_vpn_enum": "--no-vpn-enum",
        "no_crypto_analysis": "--no-crypto-analysis",
        "no_nmap": "--no-nmap",
        "nmap_no_sV": "--nmap-no-sV",
        "nmap_no_os": "--nmap-no-os",
        "nmap_no_udp": "--nmap-no-udp",
        "no_host_discovery": "--no-host-discovery",
        "no_db_auto_setup": "--no-db-auto-setup",
        "use_celery": "--use-celery",
    }

    value_map = {
        "tcp_timeout": "--tcp-timeout",
        "tcp_workers": "--tcp-workers",
        "udp_timeout": "--udp-timeout",
        "udp_retries": "--udp-retries",
        "udp_scan_mode": "--udp-scan-mode",
        "udp_scan_ports": "--udp-scan-ports",
        "udp_scan_timeout": "--udp-scan-timeout",
        "udp_scan_workers": "--udp-scan-workers",
        "udp_scan_retries": "--udp-scan-retries",
        "udp_scan_max_open_filtered": "--udp-scan-max-open-filtered",
        "ssh_timeout": "--ssh-timeout",
        "tls_timeout": "--tls-timeout",
        "tls_max_ciphers": "--tls-max-ciphers",
        "tls_enum_timeout": "--tls-enum-timeout",
        "tls_enum_workers": "--tls-enum-workers",
        "starttls_timeout": "--starttls-timeout",
        "xmpp_domain": "--xmpp-domain",
        "db_crypto_timeout": "--db-crypto-timeout",
        "extra_db_ports": "--extra-db-ports",
        "mqtt_timeout": "--mqtt-timeout",
        "mqtts_ports": "--mqtts-ports",
        "extra_mqtt_ports": "--extra-mqtt-ports",
        "other_timeout": "--other-timeout",
        "other_retries": "--other-retries",
        "vpn_udp_ports": "--vpn-udp-ports",
        "vpn_timeout": "--vpn-timeout",
        "vpn_udp_retries": "--vpn-udp-retries",
        "quic_udp_ports": "--quic-udp-ports",
        "quic_timeout": "--quic-timeout",
        "quic_retries": "--quic-retries",
        "quic_min_size": "--quic-min-size",
        "workers_ip": "--workers-ip",
        "nmap_timing": "--nmap-timing",
        "nmap_timeout": "--nmap-timeout",
        "nmap_udp_ports": "--nmap-udp-ports",
        "ip_timeout": "--ip-timeout",
        "discovery_timeout": "--discovery-timeout",
        "celery_timeout": "--celery-timeout",
        "crypto_kb_path": "--crypto-kb-path",
        "db_dsn": "--db-dsn",
        "scope_note": "--scope-note",
    }

    for key, flag in flag_map.items():
        if params.get(key):
            argv.append(flag)

    for key, flag in value_map.items():
        val = params.get(key)
        if val is not None and str(val).strip():
            argv.extend([flag, str(val)])

    return argv


def _launch_scan(targets: str, modules: List[str], params: Dict[str, Any]) -> None:
    """Launch the scan as a background process via nohup."""
    argv = _build_cli_args(targets, modules, params)
    script = str(PROJECT_ROOT / "scripts" / "run_full_scan.py")
    cmd = [sys.executable, script] + argv

    console.print()
    console.print(Panel(
        " ".join(cmd),
        title="[bold]Command",
        border_style="cyan",
        expand=False,
    ))
    console.print()

    confirm = questionary.confirm(
        "Launch this scan in the background?",
        default=True,
        style=Q_STYLE,
    ).ask()

    if not confirm:
        console.print("[yellow]Scan cancelled.[/]")
        return

    # Write output to a timestamped log file
    logs_dir = PROJECT_ROOT / "scan_logs"
    logs_dir.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = logs_dir / f"scan_{ts}.log"

    # Launch with nohup so it survives terminal close
    full_cmd = f"nohup {' '.join(cmd)} > {log_file} 2>&1 &"
    subprocess.Popen(full_cmd, shell=True, cwd=str(PROJECT_ROOT))

    console.print(
        f"\n[bold green]✔ Scan launched in background![/]\n"
        f"  Log: [cyan]{log_file}[/]\n"
        f"  The scan will continue even if you close this terminal.\n"
    )
    _ask_back()


def flow_new_scan() -> None:
    """Interactive wizard for configuring and launching a new scan."""
    _clear()
    console.print(Panel(
        "[bold]New Scan Configuration[/]\n"
        "[dim]Configure targets, modules, and parameters.[/]",
        border_style="cyan",
    ))

    # Step 1: Targets
    targets = _ask_targets()
    if not targets:
        return

    # Validate targets
    expanded = expand_targets(targets.split())
    if not expanded:
        console.print("[red]No valid IPs found in the target specification.[/]")
        _ask_back()
        return

    console.print(f"[green]→ {len(expanded)} IP(s) resolved[/]")
    if len(expanded) <= 20:
        console.print(f"  [dim]{', '.join(expanded)}[/]")
    else:
        console.print(f"  [dim]{', '.join(expanded[:10])} … and {len(expanded) - 10} more[/]")
    console.print()

    # Step 2: Scan Name
    scan_name = _ask_scan_name()
    if scan_name is None and questionary.confirm is None:
        return  # Ctrl+C
    console.print()

    # Step 3: Modules
    modules = _ask_modules()
    if not modules:
        return

    console.print(f"[green]→ Modules: {', '.join(modules)}[/]\n")

    # Step 4: Knowledge Base
    kb_path = _ask_kb_file()
    if kb_path is not None:
        console.print(f"[green]→ KB: {Path(kb_path).name}[/]\n")

    # Step 5: Parameters
    params = dict(SCAN_DEFAULTS)
    if scan_name:
        params["scope_note"] = scan_name
    if kb_path:
        params["crypto_kb_path"] = kb_path
    params = _ask_edit_parameter(params)
    if not params:
        return  # user chose "Back"

    # Step 6: Launch
    _launch_scan(targets, modules, params)


# ═══════════════════════════════════════════════════════════════════════════
# 2) ACTIVE SCANS — progress monitoring
# ═══════════════════════════════════════════════════════════════════════════

def flow_active_scans() -> None:
    """Show scans with status 'running' and allow monitoring / stopping."""
    _clear()
    console.print(Panel(
        "[bold]Active Scans[/]\n"
        "[dim]Monitor scans currently in progress.[/]",
        border_style="yellow",
    ))

    db = _get_db()
    if not db:
        console.print("[red]Cannot connect to database.[/]")
        _ask_back()
        return

    try:
        scans = db.list_scans(limit=50)
        active = [s for s in scans if s.get("status") in ("running", None)]
    except Exception as exc:
        console.print(f"[red]Error querying scans: {exc}[/]")
        _ask_back()
        db.close()
        return

    if not active:
        console.print("[yellow]No active scans found.[/]")
        # Show recent log files as a hint
        logs_dir = PROJECT_ROOT / "scan_logs"
        if logs_dir.exists():
            logs = sorted(logs_dir.glob("scan_*.log"), reverse=True)[:5]
            if logs:
                console.print("\n[dim]Recent scan log files:[/]")
                for lf in logs:
                    size = lf.stat().st_size
                    console.print(f"  [cyan]{lf.name}[/] ({size:,} bytes)")
        _ask_back()
        db.close()
        return

    # Display active scans
    table = Table(
        title="Active Scans",
        box=box.ROUNDED,
        title_style="bold yellow",
        header_style="bold white",
    )
    table.add_column("#", style="bold", width=3)
    table.add_column("Scan ID", style="cyan", max_width=12)
    table.add_column("Started", style="white")
    table.add_column("Targets", style="green")
    table.add_column("TCP Ports", justify="right")
    table.add_column("UDP Ports", justify="right")

    for idx, s in enumerate(active, 1):
        sid = str(s["id"])[:8]
        started = str(s.get("created_at", "—"))[:19]
        targets = str(s.get("target_input", "—"))[:30]
        tcp = str(s.get("tcp_open_count") or "—")
        udp = str(s.get("udp_open_count") or "—")
        table.add_row(str(idx), sid, started, targets, tcp, udp)

    console.print(table)
    console.print()

    choices = [f"{i}. {str(s['id'])[:8]} — {s.get('target_input', '?')[:30]}" for i, s in enumerate(active, 1)]
    choices.append("⬅️  Back")

    selection = questionary.select(
        "Select a scan for details:",
        choices=choices,
        style=Q_STYLE,
    ).ask()

    if selection is None or "Back" in selection:
        db.close()
        return

    idx = int(selection.split(".")[0]) - 1
    scan = active[idx]
    _show_scan_details(db, scan)
    db.close()


# ═══════════════════════════════════════════════════════════════════════════
# 3) PREVIOUS SCANS — browse history
# ═══════════════════════════════════════════════════════════════════════════

def flow_previous_scans() -> None:
    """Browse completed scans, view details, generate reports."""
    _clear()
    console.print(Panel(
        "[bold]Previous Scans[/]\n"
        "[dim]Browse completed scans, view findings, generate reports.[/]",
        border_style="green",
    ))

    db = _get_db()
    if not db:
        console.print("[red]Cannot connect to database.[/]")
        _ask_back()
        return

    try:
        scans = db.list_scans(limit=100)
    except Exception as exc:
        console.print(f"[red]Error querying scans: {exc}[/]")
        _ask_back()
        db.close()
        return

    if not scans:
        console.print("[yellow]No scans found in the database.[/]")
        _ask_back()
        db.close()
        return

    # Search / filter
    console.print(f"[dim]Total scans: {len(scans)}[/]\n")
    search = questionary.text(
        "Search (target IP, date, or blank for all):",
        default="",
        style=Q_STYLE,
    ).ask()

    if search is None:
        db.close()
        return

    if search.strip():
        needle = search.strip().lower()
        scans = [
            s for s in scans
            if needle in str(s.get("target_input", "")).lower()
            or needle in str(s.get("created_at", "")).lower()
            or needle in str(s.get("id", "")).lower()
        ]

    if not scans:
        console.print("[yellow]No scans match your search.[/]")
        _ask_back()
        db.close()
        return

    # Display scans table
    table = Table(
        title="Scan History",
        box=box.ROUNDED,
        title_style="bold green",
        header_style="bold white",
    )
    table.add_column("#", style="bold", width=3)
    table.add_column("Scan ID", style="cyan", max_width=12)
    table.add_column("Date", style="white")
    table.add_column("Targets", style="green")
    table.add_column("Status", justify="center")
    table.add_column("TCP", justify="right")
    table.add_column("UDP", justify="right")

    # Show at most 25 in the table
    display_scans = scans[:25]
    for idx, s in enumerate(display_scans, 1):
        sid = str(s["id"])[:8]
        date = str(s.get("created_at", "—"))[:19]
        targets = str(s.get("target_input", "—"))[:30]
        status_raw = s.get("status", "unknown")
        if status_raw == "completed":
            status = "[green]completed[/]"
        elif status_raw == "running":
            status = "[yellow]running[/]"
        else:
            status = f"[dim]{status_raw}[/]"
        tcp = str(s.get("tcp_open_count") or "—")
        udp = str(s.get("udp_open_count") or "—")
        table.add_row(str(idx), sid, date, targets, status, tcp, udp)

    if len(scans) > 25:
        console.print(f"[dim](Showing first 25 of {len(scans)} scans)[/]")

    console.print(table)
    console.print()

    choices = [
        f"{i}. {str(s['id'])[:8]} — {s.get('target_input', '?')[:30]} ({s.get('status', '?')})"
        for i, s in enumerate(display_scans, 1)
    ]
    choices.append("⬅️  Back")

    selection = questionary.select(
        "Select a scan:",
        choices=choices,
        style=Q_STYLE,
    ).ask()

    if selection is None or "Back" in selection:
        db.close()
        return

    idx = int(selection.split(".")[0]) - 1
    scan = display_scans[idx]
    _show_scan_details(db, scan)
    db.close()


# ═══════════════════════════════════════════════════════════════════════════
# SCAN DETAIL VIEW (shared by Active and Previous flows)
# ═══════════════════════════════════════════════════════════════════════════

def _show_scan_details(db, scan: Dict[str, Any]) -> None:
    """Show detailed information about a single scan, with sub-menu."""
    scan_id = str(scan["id"])

    while True:
        _clear()
        # Header
        console.print(Panel(
            f"[bold]Scan Details[/]\n"
            f"  ID:      [cyan]{scan_id}[/]\n"
            f"  Targets: [green]{scan.get('target_input', '—')}[/]\n"
            f"  Date:    {scan.get('created_at', '—')}\n"
            f"  Status:  {scan.get('status', '—')}",
            border_style="cyan",
        ))

        # Quick stats
        try:
            hosts = db.list_hosts(scan_id)
            ports = db.list_ports(scan_id)
            alive_count = db.count_hosts_alive(scan_id)
        except Exception as exc:
            console.print(f"[red]Error loading data: {exc}[/]")
            _ask_back()
            return

        stats_table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        stats_table.add_column("Label", style="bold cyan")
        stats_table.add_column("Value", style="green")
        stats_table.add_row("Hosts alive", str(alive_count))
        stats_table.add_row("Total hosts", str(len(hosts)))
        stats_table.add_row("Total ports", str(len(ports)))
        stats_table.add_row("TCP open", str(scan.get("tcp_open_count") or 0))
        stats_table.add_row("UDP open", str(scan.get("udp_open_count") or 0))
        console.print(stats_table)
        console.print()

        action = questionary.select(
            "What would you like to do?",
            choices=[
                "🖥️   View hosts",
                "🔌  View ports",
                "🔐  View crypto findings",
                "📄  Generate report (HTML)",
                "📄  Generate report (PDF)",
                "🪵  View scan log",
                "⬅️   Back",
            ],
            style=Q_STYLE,
        ).ask()

        if action is None or "Back" in action:
            return

        if "View hosts" in action:
            _view_hosts(db, scan_id, hosts)
        elif "View ports" in action:
            _view_ports(db, scan_id, ports)
        elif "View crypto" in action:
            _view_crypto_findings(db, scan_id)
        elif "HTML" in action:
            _generate_report(scan_id, "html")
        elif "PDF" in action:
            _generate_report(scan_id, "pdf")
        elif "scan log" in action:
            _view_scan_log()


def _view_hosts(db, scan_id: str, hosts: List[Dict[str, Any]]) -> None:
    """Display hosts table for a scan."""
    _clear()
    if not hosts:
        console.print("[yellow]No hosts found for this scan.[/]")
        _ask_back()
        return

    table = Table(
        title=f"Hosts — Scan {scan_id[:8]}",
        box=box.ROUNDED,
        title_style="bold cyan",
        header_style="bold white",
    )
    table.add_column("#", width=3)
    table.add_column("IP Address", style="cyan")
    table.add_column("Hostname", style="dim")
    table.add_column("Alive", justify="center")

    for idx, h in enumerate(hosts, 1):
        alive = "[green]✔[/]" if h.get("alive") else "[red]✘[/]"
        table.add_row(
            str(idx),
            str(h.get("ip_address", "—")),
            str(h.get("hostname") or "—"),
            alive,
        )

    console.print(table)
    _ask_back()


def _view_ports(db, scan_id: str, ports: List[Dict[str, Any]]) -> None:
    """Display ports table for a scan."""
    _clear()
    if not ports:
        console.print("[yellow]No ports found for this scan.[/]")
        _ask_back()
        return

    table = Table(
        title=f"Ports — Scan {scan_id[:8]}",
        box=box.ROUNDED,
        title_style="bold cyan",
        header_style="bold white",
    )
    table.add_column("#", width=4)
    table.add_column("IP", style="cyan")
    table.add_column("Port", style="green", justify="right")
    table.add_column("Protocol", justify="center")
    table.add_column("Status", justify="center")
    table.add_column("Service", style="dim")

    # We need to join with hosts for IP display
    host_map: Dict[str, str] = {}
    try:
        hosts = db.list_hosts(scan_id)
        host_map = {str(h["id"]): h.get("ip_address", "?") for h in hosts}
    except Exception:
        pass

    # nmap -sV service labels, keyed by (ip, port, protocol) — the ports table
    # itself carries no service column, so join it in here for display.
    svc_map: Dict[tuple, str] = {}
    try:
        for s in db.list_nmap_services_for_scan(scan_id):
            name = (s.get("service_name") or "").strip()
            product = (s.get("service_product") or "").strip()
            label = f"{name} ({product})" if name and product else (name or product)
            if label:
                svc_map[(s.get("ip_address"), s.get("port"),
                         (s.get("protocol") or "tcp"))] = label
    except Exception:
        pass

    for idx, p in enumerate(ports[:200], 1):  # cap display at 200
        ip = host_map.get(str(p.get("host_id", "")), "?")
        status_raw = p.get("status", "?")
        if status_raw == "open":
            status = "[green]open[/]"
        elif status_raw == "closed":
            status = "[red]closed[/]"
        else:
            status = f"[dim]{status_raw}[/]"
        svc = svc_map.get((ip, p.get("port"), p.get("protocol") or "tcp"), "")
        table.add_row(
            str(idx),
            ip,
            str(p.get("port", "?")),
            str(p.get("protocol", "?")),
            status,
            svc or "—",
        )

    if len(ports) > 200:
        console.print(f"[dim](Showing first 200 of {len(ports)} ports)[/]")

    console.print(table)
    _ask_back()


def _view_crypto_findings(db, scan_id: str) -> None:
    """Display crypto analysis findings for a scan."""
    _clear()
    try:
        runs = db.list_crypto_analysis_runs(scan_id)
    except Exception as exc:
        console.print(f"[red]Error: {exc}[/]")
        _ask_back()
        return

    if not runs:
        console.print("[yellow]No crypto analysis runs found for this scan.[/]")
        _ask_back()
        return

    # Use the latest run
    latest_run = runs[0]
    run_id = str(latest_run.get("id", "?"))

    try:
        findings = db.list_crypto_findings(run_id)
    except Exception as exc:
        console.print(f"[red]Error loading findings: {exc}[/]")
        _ask_back()
        return

    if not findings:
        console.print("[yellow]No findings for this crypto analysis run.[/]")
        _ask_back()
        return

    table = Table(
        title=f"Crypto Findings — Run {run_id[:8]}",
        box=box.ROUNDED,
        title_style="bold cyan",
        header_style="bold white",
    )
    table.add_column("#", width=4)
    table.add_column("Algorithm", style="cyan", max_width=30)
    table.add_column("Severity", justify="center")
    table.add_column("IP", style="dim")
    table.add_column("Port", justify="right")
    table.add_column("Service", style="dim")

    severity_colors = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "green",
    }

    for idx, f in enumerate(findings[:100], 1):
        sev = f.get("kb_status") or "unknown"
        color = severity_colors.get(sev, "dim")
        table.add_row(
            str(idx),
            str(f.get("canonical_name", "?")),
            f"[{color}]{sev}[/]",
            str(f.get("ip_address", "?")),
            str(f.get("port") or "—"),
            str(f.get("service_type") or "—"),
        )

    if len(findings) > 100:
        console.print(f"[dim](Showing first 100 of {len(findings)} findings)[/]")

    console.print(table)
    console.print()

    # Summary by severity
    by_sev: Dict[str, int] = {}
    for f in findings:
        s = f.get("kb_status") or "unknown"
        by_sev[s] = by_sev.get(s, 0) + 1

    summary_parts = []
    for sev in ("critical", "high", "medium", "low", "unknown"):
        count = by_sev.get(sev, 0)
        if count:
            color = severity_colors.get(sev, "dim")
            summary_parts.append(f"[{color}]{sev}: {count}[/]")

    if summary_parts:
        console.print("  ".join(summary_parts))

    _ask_back()


def _generate_report(scan_id: str, fmt: str) -> None:
    """Run the report generator as a subprocess."""
    script = str(PROJECT_ROOT / "scripts" / "generate_report.py")
    out_dir = str(PROJECT_ROOT / "reports")
    os.makedirs(out_dir, exist_ok=True)

    cmd = [
        sys.executable, script,
        "--scan-id", scan_id,
        "--format", fmt,
        "--output-dir", out_dir,
    ]

    console.print(f"\n[dim]Generating {fmt.upper()} report …[/]\n")
    try:
        result = subprocess.run(
            cmd,
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.stdout:
            console.print(result.stdout)
        if result.returncode != 0:
            console.print(f"[red]Report generation failed (rc={result.returncode}):[/]")
            if result.stderr:
                console.print(f"[dim]{result.stderr}[/]")
        else:
            console.print(f"[bold green]✔ Report saved to {out_dir}/[/]")
    except subprocess.TimeoutExpired:
        console.print("[red]Report generation timed out after 120s.[/]")
    except Exception as exc:
        console.print(f"[red]Error: {exc}[/]")

    _ask_back()


def _view_scan_log() -> None:
    """Let the user pick and tail a scan log file."""
    logs_dir = PROJECT_ROOT / "scan_logs"
    if not logs_dir.exists():
        console.print("[yellow]No scan_logs/ directory found.[/]")
        _ask_back()
        return

    logs = sorted(logs_dir.glob("scan_*.log"), reverse=True)[:10]
    if not logs:
        console.print("[yellow]No log files found.[/]")
        _ask_back()
        return

    choices = [f.name for f in logs]
    choices.append("⬅️  Back")

    selection = questionary.select(
        "Select a log file:",
        choices=choices,
        style=Q_STYLE,
    ).ask()

    if selection is None or "Back" in selection:
        return

    log_path = logs_dir / selection
    try:
        content = log_path.read_text(errors="replace")
        # Show last 80 lines
        lines = content.strip().split("\n")
        if len(lines) > 80:
            console.print(f"[dim](Showing last 80 of {len(lines)} lines)[/]\n")
            lines = lines[-80:]
        for line in lines:
            console.print(line)
    except Exception as exc:
        console.print(f"[red]Error reading log: {exc}[/]")

    _ask_back()


# ═══════════════════════════════════════════════════════════════════════════
# 4) KNOWLEDGE BASE — browse and search
# ═══════════════════════════════════════════════════════════════════════════

def flow_kb() -> None:
    """Browse and search the knowledge base."""
    import json

    _clear()
    console.print(Panel(
        "[bold]Knowledge Base[/]\n"
        "[dim]Browse cryptographic algorithm definitions and severity ratings.[/]",
        border_style="magenta",
    ))

    # List available KB files
    kb_files = sorted(PROJECT_ROOT.glob("knowledge_base_*.json"), key=lambda p: p.name, reverse=True)
    if not kb_files:
        console.print("[yellow]No knowledge_base_*.json files found in project root.[/]")
        _ask_back()
        return

    choices = [f.name for f in kb_files] + ["⬅️  Back"]
    selection = questionary.select(
        "Select Knowledge Base file:",
        choices=choices,
        style=Q_STYLE,
    ).ask()

    if selection is None or "Back" in selection:
        return

    kb_path = PROJECT_ROOT / selection
    try:
        with kb_path.open() as fh:
            kb_data = json.load(fh)
    except Exception as exc:
        console.print(f"[red]Error loading KB: {exc}[/]")
        _ask_back()
        return

    # Support both list and dict formats
    if isinstance(kb_data, dict):
        entries = list(kb_data.values())
    else:
        entries = kb_data

    # Stats header
    by_sev: Dict[str, int] = {}
    for e in entries:
        s = e.get("status") or e.get("severity") or "unknown"
        by_sev[s] = by_sev.get(s, 0) + 1

    sev_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green"}
    stats_parts = [f"[bold white]{len(entries)} total[/]"]
    for sev in ("critical", "high", "medium", "low"):
        n = by_sev.get(sev, 0)
        if n:
            stats_parts.append(f"[{sev_colors[sev]}]{sev}: {n}[/]")

    console.print("  " + "  |  ".join(stats_parts))
    console.print()

    while True:
        search = questionary.text(
            "Search (name, type, severity — blank to list all, 'q' to go back):",
            default="",
            style=Q_STYLE,
        ).ask()

        if search is None or search.strip().lower() == "q":
            return

        needle = search.strip().lower()
        if needle:
            matches = [
                e for e in entries
                if needle in str(e.get("name", "")).lower()
                or needle in str(e.get("canonical_name", "")).lower()
                or needle in str(e.get("type", "")).lower()
                or needle in str(e.get("status") or e.get("severity", "")).lower()
                or needle in str(e.get("description", "")).lower()
            ]
        else:
            matches = entries

        if not matches:
            console.print("[yellow]No entries match.[/]\n")
            continue

        # Show table (first 40 matches)
        table = Table(
            title=f"{len(matches)} match(es) — {selection}",
            box=box.ROUNDED,
            title_style="bold magenta",
            header_style="bold white",
        )
        table.add_column("#", width=4)
        table.add_column("Name", style="cyan", max_width=32)
        table.add_column("Type", style="dim", max_width=16)
        table.add_column("Severity", justify="center")
        table.add_column("Description", style="dim", max_width=50)

        display = matches[:40]
        for idx, e in enumerate(display, 1):
            name = str(e.get("name") or e.get("canonical_name") or "?")
            typ = str(e.get("type", "—"))
            sev = str(e.get("status") or e.get("severity") or "?")
            color = sev_colors.get(sev, "dim")
            desc = str(e.get("description") or e.get("attacks") or "—")[:80]
            table.add_row(str(idx), name, typ, f"[{color}]{sev}[/]", desc)

        if len(matches) > 40:
            console.print(f"[dim](Showing first 40 of {len(matches)} matches)[/]")

        console.print(table)
        console.print()

        # Allow drilling into an entry
        entry_choices = [f"{i}. {str(e.get('name') or e.get('canonical_name', '?'))}"
                         for i, e in enumerate(display, 1)]
        entry_choices.append("🔍  New search")
        entry_choices.append("⬅️  Back to KB file list")

        pick = questionary.select(
            "Select entry for full details, or search again:",
            choices=entry_choices,
            style=Q_STYLE,
        ).ask()

        if pick is None or "Back" in pick:
            return
        if "New search" in pick:
            continue

        # Show full entry details
        idx = int(pick.split(".")[0]) - 1
        entry = display[idx]
        _clear()
        details = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        details.add_column("Key", style="bold cyan", min_width=18)
        details.add_column("Value", style="white")
        for k, v in entry.items():
            if v is not None and str(v).strip():
                details.add_row(k, str(v))
        console.print(details)
        _ask_back()


# ═══════════════════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════════════════

def flow_host_inspection() -> None:
    """Run the optional credentialed (authenticated) deep inspection of one host.

    Pick a scan and a discovered host, supply SSH credentials, and run the
    inspection inline. Results enrich that host's findings (detected runtime +
    validated, sequenced remediation) in the report.
    """
    _clear()
    console.print(Panel(
        "[bold]Credentialed Host Inspection[/]\n"
        "[dim]Log into a discovered host over SSH, detect runtime/library versions,\n"
        "and validate that recommended cryptographic remediations are achievable.[/]",
        border_style="cyan",
    ))

    db = _get_db()
    if not db:
        console.print("[red]Cannot connect to database.[/]")
        _ask_back()
        return

    try:
        scans = db.list_scans(limit=100)
    except Exception as exc:
        console.print(f"[red]Error querying scans: {exc}[/]")
        _ask_back()
        db.close()
        return

    if not scans:
        console.print("[yellow]No scans found — run a scan first.[/]")
        _ask_back()
        db.close()
        return

    scan_choices = [
        f"{s.get('scope_note') or 'scan'} · {str(s['id'])[:8]} · {s.get('target_input', '')}"
        for s in scans
    ]
    picked = questionary.select("Select a scan:", choices=scan_choices + ["← Back"], style=Q_STYLE).ask()
    if picked is None or "Back" in picked:
        db.close()
        return
    scan = scans[scan_choices.index(picked)]
    scan_id = str(scan["id"])

    # Pick a discovered host (or enter an IP manually).
    try:
        hosts = [h["ip_address"] for h in db.list_hosts(scan_id) if h.get("ip_address")]
    except Exception:
        hosts = []
    db.close()

    if hosts:
        ip = questionary.select("Select host IP to inspect:", choices=hosts + ["Enter manually…"], style=Q_STYLE).ask()
        if ip is None:
            return
        if "manually" in ip:
            ip = questionary.text("Host IP:", style=Q_STYLE).ask()
    else:
        ip = questionary.text("Host IP to inspect:", style=Q_STYLE).ask()
    if not ip:
        return

    username = questionary.text("SSH username:", default="ubuntu", style=Q_STYLE).ask()
    if username is None:
        return
    port = questionary.text("SSH port:", default="22", style=Q_STYLE).ask() or "22"
    auth = questionary.select("Authentication:", choices=["Private key (.pem)", "Password"], style=Q_STYLE).ask()
    if auth is None:
        return

    argv = ["--scan-id", scan_id, "--ip", ip.strip(), "--username", username.strip(), "--port", port.strip()]
    if "key" in auth.lower():
        key_path = questionary.text("Path to private key:", style=Q_STYLE).ask()
        if not key_path:
            return
        argv += ["--key-path", key_path.strip()]
    else:
        password = questionary.password("SSH password:", style=Q_STYLE).ask()
        if password is None:
            return
        argv += ["--password", password]

    console.print(f"\n[cyan]Inspecting {ip} …[/]")
    try:
        from scripts.run_host_inspection import main as inspect_main
        rc = inspect_main(argv)
        if rc == 0:
            console.print("[green]✔ Inspection complete. Re-open the report to see runtime details and validated remediation.[/]")
        else:
            console.print("[yellow]Inspection did not complete successfully (see message above).[/]")
    except Exception as exc:
        console.print(f"[red]Inspection failed: {exc}[/]")
    _ask_back()


def flow_add_manual_finding() -> None:
    """Add an analyst-entered (manual) crypto finding / CPT to a scan.

    Only the algorithm is required. Blank fields are auto-enriched at report time
    (KB lookup); fill the recommendation to provide a complete CPT used as-is.
    Each field accepts free text or a value picked from the knowledge base.
    """
    _clear()
    console.print(Panel(
        "[bold]Add Manual Finding / CPT[/]\n"
        "[dim]Manually add an analyst-known finding. It appears in the report alongside\n"
        "the automatic findings. Blank fields auto-enrich; a recommendation = complete CPT.[/]",
        border_style="magenta",
    ))

    db = _get_db()
    if not db:
        console.print("[red]Cannot connect to database.[/]")
        _ask_back()
        return
    try:
        scans = db.list_scans(limit=100)
    except Exception as exc:
        console.print(f"[red]Error querying scans: {exc}[/]")
        _ask_back()
        db.close()
        return
    if not scans:
        console.print("[yellow]No scans found — run a scan first.[/]")
        _ask_back()
        db.close()
        return

    scan_choices = [
        f"{s.get('scope_note') or 'scan'} · {str(s['id'])[:8]} · {s.get('target_input', '')}"
        for s in scans
    ]
    picked = questionary.select("Select a scan:", choices=scan_choices + ["← Back"], style=Q_STYLE).ask()
    if picked is None or "Back" in picked:
        db.close()
        return
    scan_id = str(scans[scan_choices.index(picked)]["id"])

    # KB algorithm names for type-or-pick.
    kb_names = []
    try:
        import os as _os
        from crypto_analysis.kb_lookup import KnowledgeBase
        kbp = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "knowledge_base_0.json")
        kb_names = sorted(KnowledgeBase.from_file(kbp)._index.keys())
    except Exception:
        kb_names = []

    if kb_names:
        algo = questionary.autocomplete(
            "Algorithm (type freely or pick from KB):", choices=kb_names, style=Q_STYLE,
        ).ask()
    else:
        algo = questionary.text("Algorithm:", style=Q_STYLE).ask()
    if not algo or not algo.strip():
        db.close()
        return

    sev = questionary.select(
        "Severity:", choices=["(auto from KB)", "low", "medium", "high", "critical"], style=Q_STYLE,
    ).ask()
    severity = None if (not sev or "auto" in sev) else sev

    def _opt(prompt):
        v = questionary.text(prompt, style=Q_STYLE).ask()
        return (v or "").strip() or None

    ip = _opt("IP (optional):")
    port_raw = questionary.text("Port (optional):", style=Q_STYLE).ask() or ""
    port = int(port_raw.strip()) if port_raw.strip().isdigit() else None
    service = _opt("Service (optional):")
    oid = _opt("OID (optional):")
    role = _opt("Role / Context (optional):")
    attack = _opt("Attack vector (optional):")
    reco = _opt("Recommendation (optional — fill = complete CPT, no enrichment):")

    try:
        db.insert_manual_finding(
            scan_id=scan_id, canonical_name=algo.strip(), severity=severity,
            ip_address=ip, port=port, service_type=service, oid=oid,
            algorithm_role=role, attack_vector=attack, recommendation=reco,
        )
        console.print("[green]✔ Manual finding added. It will appear in the report.[/]")
    except Exception as exc:
        console.print(f"[red]Failed to add finding: {exc}[/]")
    finally:
        db.close()
    _ask_back()


def main_menu() -> None:
    """Run the interactive main menu loop."""
    while True:
        _clear()
        console.print(BANNER)

        action = questionary.select(
            "Main Menu:",
            choices=[
                "🔍  New Scan",
                "⏳  Active Scans",
                "📋  Previous Scans",
                "🔑  Credentialed Inspection",
                "📝  Add Manual Finding",
                "📚  Knowledge Base",
                "🚪  Exit",
            ],
            style=Q_STYLE,
        ).ask()

        if action is None or "Exit" in action:
            console.print("\n[bold cyan]Goodbye![/]\n")
            break

        if "New Scan" in action:
            flow_new_scan()
        elif "Active" in action:
            flow_active_scans()
        elif "Previous" in action:
            flow_previous_scans()
        elif "Credentialed Inspection" in action:
            flow_host_inspection()
        elif "Add Manual Finding" in action:
            flow_add_manual_finding()
        elif "Knowledge Base" in action:
            flow_kb()


# ═══════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def main() -> int:
    """Entry point — run health checks then launch the menu."""
    _clear()
    console.print(BANNER)

    ok = run_health_checks()
    if not ok:
        proceed = questionary.confirm(
            "Essential services failed. Continue anyway?",
            default=False,
            style=Q_STYLE,
        ).ask()
        if not proceed:
            return 1

    main_menu()
    return 0


if __name__ == "__main__":
    sys.exit(main())
