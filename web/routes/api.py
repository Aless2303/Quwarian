"""API routes — HTMX endpoints for real-time interactions."""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

from web.templating import templates

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

router = APIRouter(prefix="/api")


def _get_db(request: Request = None):
    """Return a Database instance (or None).

    In remote mode, connects to the master node's PostgreSQL via its
    SSH-reachable IP.
    """
    dsn_override = None
    if request is not None:
        mode = request.session.get("mode", "local")
        ssh_host = request.session.get("ssh_host")
        if mode == "remote" and ssh_host:
            user = os.environ.get("DISCOVERY_DB_USER", "quwarian")
            pwd = os.environ.get("DISCOVERY_DB_PASSWORD", "parola123")
            port = os.environ.get("DISCOVERY_DB_PORT", "5432")
            db_name = os.environ.get("DISCOVERY_DB_NAME", "quwarian_discovery")
            dsn_override = f"postgresql://{user}:{pwd}@{ssh_host}:{port}/{db_name}?connect_timeout=3"
    from discovery_module.db import database_from_env_configured
    return database_from_env_configured(
        auto_setup=(dsn_override is None),
        dsn_override=dsn_override,
    )


def _get_db_dsn(request: Request) -> str | None:
    """Return the DSN string for the DB connection (for CLI tools)."""
    mode = request.session.get("mode", "local")
    ssh_host = request.session.get("ssh_host")
    if mode == "remote" and ssh_host:
        user = os.environ.get("DISCOVERY_DB_USER", "quwarian")
        pwd = os.environ.get("DISCOVERY_DB_PASSWORD", "parola123")
        port = os.environ.get("DISCOVERY_DB_PORT", "5432")
        db_name = os.environ.get("DISCOVERY_DB_NAME", "quwarian_discovery")
        return f"postgresql://{user}:{pwd}@{ssh_host}:{port}/{db_name}?connect_timeout=3"
    return None


# ── SSH Test ──────────────────────────────────────────────────────────────

@router.post("/ssh/test", response_class=HTMLResponse)
async def ssh_test(request: Request):
    """Test SSH connectivity — called via HTMX."""
    session = request.session
    host = session.get("ssh_host", "")
    user = session.get("ssh_user", "ubuntu")
    key_path = session.get("ssh_key_path", "")
    port = session.get("ssh_port", 22)

    if not host or not key_path:
        return HTMLResponse(
            '<div class="text-red-400">Missing SSH host or key path.</div>'
        )

    cmd = [
        "ssh", "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        "-o", "BatchMode=yes",
        "-i", key_path,
        "-p", str(port),
        f"{user}@{host}",
        "echo OK && uname -a",
    ]

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd, capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            output = result.stdout.strip()
            return HTMLResponse(
                f'<div class="text-green-400 space-y-2 w-full">'
                f'  <p class="font-bold">✔ Connection successful!</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg overflow-x-auto whitespace-pre-wrap break-all">{output}</pre>'
                f'</div>'
            )
        else:
            err = result.stderr.strip() or "Connection failed"
            return HTMLResponse(
                f'<div class="text-red-400 w-full">'
                f'  <p class="font-bold">✘ Connection failed</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg overflow-x-auto whitespace-pre-wrap break-all">{err}</pre>'
                f'</div>'
            )
    except subprocess.TimeoutExpired:
        return HTMLResponse(
            '<div class="text-red-400">✘ Connection timed out (15s)</div>'
        )
    except Exception as exc:
        return HTMLResponse(
            f'<div class="text-red-400">✘ Error: {exc}</div>'
        )


# ── Deploy Code to Remote ────────────────────────────────────────────────

@router.post("/deploy/rsync", response_class=HTMLResponse)
async def deploy_rsync(request: Request):
    """Rsync project code to the remote host."""
    session = request.session
    host = session.get("ssh_host", "")
    user = session.get("ssh_user", "ubuntu")
    key_path = session.get("ssh_key_path", "")
    port = session.get("ssh_port", 22)
    remote_dir = session.get("remote_project_dir", "~/NEW_LICENTA")

    if not host or not key_path:
        return HTMLResponse('<div class="text-red-400">SSH not configured.</div>')

    ssh_cmd = f"ssh -o StrictHostKeyChecking=no -i {key_path} -p {port}"
    cmd = [
        "rsync", "-avz", "--delete",
        "--exclude", "__pycache__",
        "--exclude", ".git",
        "--exclude", "*.pyc",
        "--exclude", ".venv",
        "--exclude", ".env",
        "--exclude", "scan_logs",
        "--exclude", "reports",
        "--exclude", "git_clones_inspiration",
        "-e", ssh_cmd,
        f"{PROJECT_ROOT}/",
        f"{user}@{host}:{remote_dir}/",
    ]

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd, capture_output=True, text=True, timeout=120
        )
        if result.returncode == 0:
            lines = result.stdout.strip().split("\n")
            summary = "\n".join(lines[-5:]) if len(lines) > 5 else result.stdout.strip()
            return HTMLResponse(
                f'<div class="text-green-400 space-y-2">'
                f'  <p class="font-bold">✔ Code deployed successfully!</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg max-h-40 overflow-y-auto">{summary}</pre>'
                f'</div>'
            )
        else:
            return HTMLResponse(
                f'<div class="text-red-400">'
                f'  <p class="font-bold">✘ Deploy failed</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg">{result.stderr.strip()}</pre>'
                f'</div>'
            )
    except subprocess.TimeoutExpired:
        return HTMLResponse('<div class="text-red-400">✘ Deploy timed out (120s)</div>')
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Error: {exc}</div>')


# ── Ansible Operations ────────────────────────────────────────────────────

@router.post("/ansible/setup", response_class=HTMLResponse)
async def ansible_setup(request: Request):
    """Run ansible-playbook playbooks/setup.yml."""
    # A from-scratch setup (after full_clean: apt packages + venv + pip on every
    # node) legitimately runs longer than the default. 10 min was too short and
    # guillotined real first-time runs; give it 30.
    return await _run_ansible_playbook("setup.yml", timeout_s=1800)


@router.post("/ansible/deploy", response_class=HTMLResponse)
async def ansible_deploy(request: Request):
    """Run ansible-playbook playbooks/deploy.yml."""
    return await _run_ansible_playbook("deploy.yml", timeout_s=1200)


@router.post("/ansible/start-celery", response_class=HTMLResponse)
async def ansible_start_celery(request: Request):
    """Run start_celery.yml — (re)start Celery workers on all nodes."""
    return await _run_ansible_playbook("start_celery.yml")


@router.post("/ansible/teardown", response_class=HTMLResponse)
async def ansible_teardown(request: Request):
    """Run teardown.yml — stop Celery workers only."""
    return await _run_ansible_playbook("teardown.yml")


@router.post("/ansible/teardown-full", response_class=HTMLResponse)
async def ansible_teardown_full(request: Request):
    """Run teardown.yml -e full_clean=true — remove everything."""
    return await _run_ansible_playbook("teardown.yml", extra_vars={"full_clean": "true"})


async def _run_ansible_playbook(
    playbook: str, extra_vars: dict | None = None, timeout_s: int = 600,
) -> HTMLResponse:
    """Execute an Ansible playbook and return HTML result."""
    ansible_dir = PROJECT_ROOT / "ansible"
    playbook_path = ansible_dir / "playbooks" / playbook

    if not playbook_path.is_file():
        return HTMLResponse(
            f'<div class="text-red-400">✘ Playbook not found: {playbook}</div>'
        )

    cmd = ["ansible-playbook", f"playbooks/{playbook}"]
    if extra_vars:
        for k, v in extra_vars.items():
            cmd.extend(["-e", f"{k}={v}"])

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd, capture_output=True, text=True,
            timeout=timeout_s, cwd=str(ansible_dir),
        )
        output = result.stdout.strip()
        # Limit output size for display
        lines = output.split("\n")
        if len(lines) > 50:
            output = "\n".join(lines[:10]) + f"\n\n... ({len(lines) - 20} lines omitted) ...\n\n" + "\n".join(lines[-10:])

        if result.returncode == 0:
            return HTMLResponse(
                f'<div class="text-green-400 space-y-2">'
                f'  <p class="font-bold">✔ {playbook} completed successfully!</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg max-h-64 overflow-y-auto">{output}</pre>'
                f'</div>'
            )
        else:
            combined = output + "\n" + result.stderr.strip()
            return HTMLResponse(
                f'<div class="text-red-400 space-y-2">'
                f'  <p class="font-bold">✘ {playbook} failed (rc={result.returncode})</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg max-h-64 overflow-y-auto">{combined}</pre>'
                f'</div>'
            )
    except subprocess.TimeoutExpired as exc:
        # Surface whatever ran before the cutoff so the user sees the last task
        # instead of a blind "timed out". stdout/stderr may be bytes or str.
        def _txt(v):
            if v is None:
                return ""
            return v.decode(errors="replace") if isinstance(v, bytes) else v
        partial = (_txt(exc.stdout) + "\n" + _txt(exc.stderr)).strip()
        tail = "\n".join(partial.split("\n")[-12:]) if partial else "(no output captured)"
        return HTMLResponse(
            f'<div class="text-red-400 space-y-2">'
            f'  <p class="font-bold">✘ {playbook} timed out after {timeout_s // 60} min</p>'
            f'  <p class="text-sm text-gray-400">Last output before the cutoff (the run may '
            f'still be progressing on a slow node):</p>'
            f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg max-h-64 overflow-y-auto">{tail}</pre>'
            f'</div>'
        )
    except FileNotFoundError:
        return HTMLResponse(
            '<div class="text-red-400">✘ ansible-playbook not found. Install Ansible first.</div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Error: {exc}</div>')


# ── Scan Launch ───────────────────────────────────────────────────────────

@router.post("/scans/launch", response_class=HTMLResponse)
async def launch_scan(request: Request):
    """Launch a scan in the background and return status via HTMX."""
    form = await request.form()
    targets = form.get("targets", "").strip()
    modules_json = form.get("modules", "[]")
    params_json = form.get("params", "{}")

    if not targets:
        return HTMLResponse('<div class="text-red-400">No targets specified.</div>')

    import json
    try:
        modules = json.loads(modules_json)
        params = json.loads(params_json)
    except json.JSONDecodeError:
        return HTMLResponse('<div class="text-red-400">Invalid parameters.</div>')

    # Build the command line
    script = str(PROJECT_ROOT / "scripts" / "run_full_scan.py")
    cmd_parts = [sys.executable, script] + targets.split()
    cmd_parts.extend(["--modules"] + modules)

    # Add parameters as CLI flags
    from quwarian import SCAN_DEFAULTS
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
        "snmp_community": "--snmp-community",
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
        # Optional upfront credentialed inspection (Flow 2): a JSON list of
        # per-host targets, each with its own SSH credentials.
        "inspect_targets_json": "--inspect-targets-json",
    }

    for key, flag in flag_map.items():
        if params.get(key):
            cmd_parts.append(flag)

    for key, flag in value_map.items():
        val = params.get(key)
        if val is not None and str(val).strip():
            cmd_parts.extend([flag, str(val)])

    # Launch background scan
    logs_dir = PROJECT_ROOT / "scan_logs"
    logs_dir.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = logs_dir / f"scan_{ts}.log"

    session = request.session
    mode = session.get("mode", "local")

    if mode == "remote":
        # Execute on remote host via SSH
        ssh_host = session.get("ssh_host", "")
        ssh_user = session.get("ssh_user", "ubuntu")
        ssh_key = session.get("ssh_key_path", "")
        ssh_port = session.get("ssh_port", 22)
        remote_dir = session.get("remote_project_dir", "~/NEW_LICENTA")

        # Build remote-compatible CLI args (strip local python/script paths)
        remote_args = []
        for part in cmd_parts[2:]:  # skip sys.executable and local script path
            remote_args.append(part)

        # Always disable DB auto-setup for remote scans — the database is
        # already provisioned by Ansible.  Without this flag, worker nodes
        # attempt `sudo -u postgres` which fails on machines without a
        # local PostgreSQL installation.
        if "--no-db-auto-setup" not in remote_args:
            remote_args.append("--no-db-auto-setup")

        # NOTE: We intentionally do NOT inject a default --db-dsn here.
        # Each node (master + workers) has DISCOVERY_DB_DSN set in its
        # environment by Ansible, pointing to the correct address
        # (localhost on master, master's internal IP on workers).
        # Injecting --db-dsn with localhost would override the workers'
        # correct env var and break distributed scans.

        # Build the remote command — nohup + full FD redirect + exit 0
        # to force the remote shell to close so SSH returns immediately.
        # Source .env first so the orchestrator picks up DISCOVERY_DB_DSN
        # (Ansible-generated, uses master's internal IP reachable from all nodes).
        import shlex
        quoted_args = ' '.join(shlex.quote(a) for a in remote_args)
        remote_cmd = (
            f"cd {remote_dir} && source .env && mkdir -p scan_logs && "
            f"nohup .venv/bin/python scripts/run_full_scan.py "
            f"{quoted_args} "
            f"> scan_logs/scan_{ts}.log 2>&1 < /dev/null & exit 0"
        )
        # Use list form to avoid local shell quoting issues
        ssh_cmd = [
            "ssh", "-o", "StrictHostKeyChecking=no",
            "-i", ssh_key, "-p", str(ssh_port),
            f"{ssh_user}@{ssh_host}",
            f"PYTHONPATH={remote_dir} {remote_cmd}",
        ]
    else:
        ssh_cmd = None

    try:
        if mode == "remote":
            # For remote, use list form (no shell) to avoid quoting issues
            try:
                result = await asyncio.to_thread(
                    subprocess.run, ssh_cmd,
                    capture_output=True, text=True, timeout=15,
                )
                if result.returncode != 0:
                    err = result.stderr.strip() or "SSH command failed"
                    return HTMLResponse(
                        f'<div class="text-red-400 space-y-2">'
                        f'  <p class="text-xl font-bold">✘ Scan launch failed</p>'
                        f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg">{err}</pre>'
                        f'</div>'
                    )
                ssh_output = result.stdout.strip()
            except subprocess.TimeoutExpired:
                # SSH timed out but the scan likely started — treat as success
                ssh_output = "SSH session timed out (scan likely started in background)"
        else:
            ssh_output = ""
            log_fh = open(log_file, "w")
            subprocess.Popen(
                cmd_parts,
                stdout=log_fh,
                stderr=log_fh,
                cwd=str(PROJECT_ROOT),
                start_new_session=True,
            )
            log_fh.close()

        log_info = log_file.name if mode == "local" else f"remote:scan_logs/scan_{ts}.log"
        pid_line = f'<p class="text-gray-500 text-xs">{ssh_output}</p>' if ssh_output else ""
        return HTMLResponse(
            f'<div class="text-green-400 space-y-3">'
            f'  <p class="text-xl font-bold">✔ Scan launched!</p>'
            f'  <p class="text-gray-400">Targets: <span class="text-cyan-400">{targets}</span></p>'
            f'  <p class="text-gray-400">Modules: <span class="text-cyan-400">{", ".join(modules)}</span></p>'
            f'  <p class="text-gray-400 text-sm">Log: {log_info}</p>'
            f'  {pid_line}'
            f'  <p class="text-sm text-gray-500 mt-2">The scan runs in the background. Track progress in Active Scans.</p>'
            f'  <a href="/scans/active" class="inline-block mt-4 px-6 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg transition">'
            f'    View Active Scans →</a>'
            f'</div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Launch failed: {exc}</div>')


# ── Credentialed Host Inspection ──────────────────────────────────────────

@router.post("/inspect/launch", response_class=HTMLResponse)
async def launch_inspection(request: Request):
    """Launch the optional credentialed deep inspection of one host (Flow 1).

    Triggered from a scan's detail page: pick a discovered IP, supply SSH
    credentials, and run ``scripts/run_host_inspection.py`` in the background.
    The result enriches that host's findings on the next report view.
    """
    form = await request.form()
    scan_id = (form.get("scan_id") or "").strip()
    ip = (form.get("ip") or "").strip()
    username = (form.get("username") or "root").strip()
    port = (form.get("port") or "22").strip()
    key_path = (form.get("key_path") or "").strip()
    key_data = (form.get("key_data") or "").strip()
    password = (form.get("password") or "").strip()

    if not scan_id or not ip:
        return HTMLResponse('<div class="text-red-400">scan_id and ip are required.</div>')
    if not key_path and not key_data and not password:
        return HTMLResponse('<div class="text-red-400">Provide an SSH private key (paste or path) or a password.</div>')

    script = str(PROJECT_ROOT / "scripts" / "run_host_inspection.py")
    args = ["--scan-id", scan_id, "--ip", ip, "--username", username, "--port", port]
    if key_data:
        args += ["--key-data", key_data]
    elif key_path:
        args += ["--key-path", key_path]
    if password:
        args += ["--password", password]
    db_dsn = _get_db_dsn(request)
    if db_dsn:
        args += ["--db-dsn", db_dsn]

    logs_dir = PROJECT_ROOT / "scan_logs"
    logs_dir.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = logs_dir / f"inspect_{ts}.log"

    session = request.session
    mode = session.get("mode", "local")

    try:
        if mode == "remote":
            ssh_host = session.get("ssh_host", "")
            ssh_user = session.get("ssh_user", "ubuntu")
            ssh_key = session.get("ssh_key_path", "")
            ssh_port = session.get("ssh_port", 22)
            remote_dir = session.get("remote_project_dir", "~/NEW_LICENTA")
            import shlex
            quoted = " ".join(shlex.quote(a) for a in args)
            remote_cmd = (
                f"cd {remote_dir} && source .env && mkdir -p scan_logs && "
                f"nohup .venv/bin/python scripts/run_host_inspection.py {quoted} "
                f"> scan_logs/inspect_{ts}.log 2>&1 < /dev/null & exit 0"
            )
            ssh_cmd = [
                "ssh", "-o", "StrictHostKeyChecking=no", "-i", ssh_key,
                "-p", str(ssh_port), f"{ssh_user}@{ssh_host}",
                f"PYTHONPATH={remote_dir} {remote_cmd}",
            ]
            try:
                await asyncio.to_thread(
                    subprocess.run, ssh_cmd, capture_output=True, text=True, timeout=15,
                )
            except subprocess.TimeoutExpired:
                pass
        else:
            cmd_parts = [sys.executable, script] + args
            log_fh = open(log_file, "w")
            subprocess.Popen(
                cmd_parts, stdout=log_fh, stderr=log_fh,
                cwd=str(PROJECT_ROOT), start_new_session=True,
            )
            log_fh.close()

        return HTMLResponse(
            f'<div class="text-green-400 space-y-2">'
            f'  <p class="text-lg font-bold">✔ Inspection started for {ip}</p>'
            f'  <p class="text-gray-400 text-sm">Runs in the background; re-open the report '
            f'to see runtime details and validated remediation for this host.</p>'
            f'</div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Inspection launch failed: {exc}</div>')


# ── Manual (analyst-entered) Crypto Findings ──────────────────────────────

@router.post("/findings/manual", response_class=HTMLResponse)
async def add_manual_finding(request: Request):
    """Add an analyst-entered crypto finding / CPT to a scan.

    Only ``scan_id`` and ``canonical_name`` are required. Any field left blank is
    auto-enriched at report time (KB lookup + contextual enrichment); if the
    analyst fills the recommendation, the entry is used as a complete CPT with no
    enrichment.
    """
    form = await request.form()
    scan_id = (form.get("scan_id") or "").strip()
    canonical_name = (form.get("canonical_name") or "").strip()
    if not scan_id or not canonical_name:
        return HTMLResponse('<div class="text-red-400">Algorithm name is required.</div>')

    def _clean(key):
        val = (form.get(key) or "").strip()
        return val or None

    port_raw = (form.get("port") or "").strip()
    port = int(port_raw) if port_raw.isdigit() else None

    db = _get_db(request)
    if not db:
        return HTMLResponse('<div class="text-red-400">Database unavailable.</div>')
    try:
        db.insert_manual_finding(
            scan_id=scan_id, canonical_name=canonical_name,
            severity=_clean("severity"), ip_address=_clean("ip_address"), port=port,
            protocol=_clean("protocol"), service_type=_clean("service_type"),
            oid=_clean("oid"), algorithm_role=_clean("algorithm_role"),
            attack_vector=_clean("attack_vector"), recommendation=_clean("recommendation"),
        )
        return HTMLResponse(
            '<div class="text-green-400">✔ Manual finding added. '
            'It will appear in the report and the crypto findings list.</div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Failed: {exc}</div>')
    finally:
        try:
            db.close()
        except Exception:
            pass


@router.post("/findings/manual/{finding_id}/update", response_class=HTMLResponse)
async def update_manual_finding(request: Request, finding_id: str):
    """Edit any field of one analyst-entered manual finding.

    Only fields present in the form are written; blank text values clear the
    field (sent as empty string -> stored as ""). The numeric ``port`` is the
    one exception: a blank port is left unchanged rather than cleared.
    """
    form = await request.form()

    def _val(key):
        # Distinguish "not submitted" (leave as is) from "submitted blank" (clear).
        if key not in form:
            return None
        v = (form.get(key) or "").strip()
        return v if v else ""  # "" = submitted blank → writer clears the column

    port_raw = (form.get("port") or "").strip()
    port = int(port_raw) if port_raw.isdigit() else None

    db = _get_db(request)
    if not db:
        return HTMLResponse('<div class="text-red-400">Database unavailable.</div>')
    try:
        # _val() already encodes intent: None = "not submitted" (leave the
        # column unchanged) and "" = "submitted blank" (clear it). The writer
        # skips None but writes "", so passing _val() straight through is what
        # makes a blank actually clear the field. (An earlier version wrapped
        # "" back into None, which silently dropped every clear.)
        db.update_manual_finding(
            finding_id,
            canonical_name=_val("canonical_name"),
            severity=_val("severity"), ip_address=_val("ip_address"), port=port,
            protocol=_val("protocol"), service_type=_val("service_type"),
            oid=_val("oid"), algorithm_role=_val("algorithm_role"),
            attack_vector=_val("attack_vector"), recommendation=_val("recommendation"),
        )
        return HTMLResponse(
            '<div class="text-green-400 text-sm">✔ Saved. '
            '<script>setTimeout(() => location.reload(), 700);</script></div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ {exc}</div>')
    finally:
        try:
            db.close()
        except Exception:
            pass


@router.post("/findings/override", response_class=HTMLResponse)
async def override_finding(request: Request):
    """Create/replace an analyst override for an automatically-detected finding.

    Identity is (scan_id, ip_address, port, canonical_name). The override edits
    the displayed severity / attack vector / recommendation / role without
    touching the raw scan data; it is applied at enrichment time in both the web
    view and the generated report.
    """
    form = await request.form()
    scan_id = (form.get("scan_id") or "").strip()
    canonical_name = (form.get("canonical_name") or "").strip()
    if not scan_id or not canonical_name:
        return HTMLResponse('<div class="text-red-400">Missing finding identity.</div>')

    def _clean(key):
        val = (form.get(key) or "").strip()
        return val or None

    port_raw = (form.get("port") or "").strip()
    port = int(port_raw) if port_raw.isdigit() else None
    ip_address = _clean("ip_address")

    db = _get_db(request)
    if not db:
        return HTMLResponse('<div class="text-red-400">Database unavailable.</div>')
    try:
        db.upsert_finding_override(
            scan_id=scan_id, canonical_name=canonical_name,
            ip_address=ip_address, port=port,
            severity=_clean("severity"), algorithm_role=_clean("algorithm_role"),
            attack_vector=_clean("attack_vector"), recommendation=_clean("recommendation"),
        )
        return HTMLResponse(
            '<div class="text-green-400 text-sm">✔ Saved. '
            '<script>setTimeout(() => location.reload(), 700);</script></div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ {exc}</div>')
    finally:
        try:
            db.close()
        except Exception:
            pass


@router.post("/findings/manual/{finding_id}/delete", response_class=HTMLResponse)
async def delete_manual_finding(request: Request, finding_id: str):
    """Delete one analyst-entered manual finding by id."""
    db = _get_db(request)
    if not db:
        return HTMLResponse('<div class="text-red-400">Database unavailable.</div>')
    try:
        db.delete_manual_finding(finding_id)
        return HTMLResponse('<div class="text-gray-500 text-sm">Removed.</div>')
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ {exc}</div>')
    finally:
        try:
            db.close()
        except Exception:
            pass


# ── Stop Scan ─────────────────────────────────────────────────────────────

@router.post("/scans/{scan_id}/stop", response_class=HTMLResponse)
async def stop_scan(request: Request, scan_id: str):
    """Mark a running scan as stopped."""
    db = _get_db(request)
    if not db:
        return HTMLResponse('<div class="text-red-400">Cannot connect to database.</div>')
    try:
        scan = db.get_scan_by_id(scan_id)
        if not scan:
            return HTMLResponse('<div class="text-red-400">Scan not found.</div>')
        if scan.get("status") != "running":
            return HTMLResponse(
                f'<div class="text-yellow-400">Scan is already {scan.get("status", "unknown")}.</div>'
            )
        db.update_scan_stats(scan_id, status="stopped")
        return HTMLResponse(
            '<div class="text-green-400 space-y-2">'
            '  <p class="font-bold">✔ Stop requested</p>'
            '  <p class="text-gray-400 text-sm">The orchestrator revokes in-flight Celery tasks within a few seconds '
            'and queued tasks abort on pickup; no further scanning runs for this scan.</p>'
            '  <script>setTimeout(() => location.reload(), 2000);</script>'
            '</div>'
        )
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Error: {exc}</div>')
    finally:
        db.close()


# ── Report Generation ─────────────────────────────────────────────────────

@router.post("/scans/{scan_id}/report", response_class=HTMLResponse)
async def generate_report(request: Request, scan_id: str):
    """Generate a report for a scan."""
    form = await request.form()
    fmt = form.get("format", "html")

    script = str(PROJECT_ROOT / "scripts" / "generate_report.py")
    out_dir = str(PROJECT_ROOT / "reports")
    os.makedirs(out_dir, exist_ok=True)

    cmd = [sys.executable, script, "--scan-id", scan_id, "--format", fmt, "--output-dir", out_dir]

    dsn = _get_db_dsn(request)
    if dsn:
        cmd.extend(["--db-dsn", dsn])

    # Forward filter parameters if provided
    filter_ips = form.get("filter_ips", "").strip()
    filter_ports = form.get("filter_ports", "").strip()
    filter_services = form.get("filter_services", "").strip()
    filter_severities = form.get("filter_severities", "").strip()
    if filter_ips:
        cmd.extend(["--filter-ips", filter_ips])
    if filter_ports:
        cmd.extend(["--filter-ports", filter_ports])
    if filter_services:
        cmd.extend(["--filter-services", filter_services])
    if filter_severities:
        cmd.extend(["--filter-severities", filter_severities])

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd, capture_output=True, text=True,
            timeout=600, cwd=str(PROJECT_ROOT),
        )
        if result.returncode == 0:
            base = f"report_{scan_id[:8]}"
            links = ""
            if fmt in ("html", "both"):
                links += (
                    f'<a href="/reports/{base}.html" target="_blank" download'
                    f' class="inline-block px-4 py-1 bg-cyan-700 hover:bg-cyan-600 text-white'
                    f' rounded text-sm transition mr-2">⬇ Download HTML</a>'
                )
            if fmt in ("pdf", "both"):
                links += (
                    f'<a href="/reports/{base}.pdf" target="_blank" download'
                    f' class="inline-block px-4 py-1 bg-cyan-700 hover:bg-cyan-600 text-white'
                    f' rounded text-sm transition">⬇ Download PDF</a>'
                )
            return HTMLResponse(
                f'<div class="text-green-400 space-y-3">'
                f'  <p class="font-bold">✔ Report generated ({fmt.upper()})</p>'
                f'  <div class="mt-2">{links}</div>'
                f'</div>'
            )
        else:
            return HTMLResponse(
                f'<div class="text-red-400">'
                f'  <p class="font-bold">✘ Report generation failed</p>'
                f'  <pre class="text-sm text-gray-400 bg-quw-darker border border-quw-border p-3 rounded-lg">{result.stderr.strip()}</pre>'
                f'</div>'
            )
    except subprocess.TimeoutExpired:
        return HTMLResponse('<div class="text-red-400">✘ Report generation timed out</div>')
    except Exception as exc:
        return HTMLResponse(f'<div class="text-red-400">✘ Error: {exc}</div>')


# ── Health Check ──────────────────────────────────────────────────────────

@router.get("/health", response_class=HTMLResponse)
async def health_check(request: Request):
    """Check system health — returns HTMX-friendly HTML.

    In remote mode, checks are executed on the remote host via SSH.
    In local mode, checks run directly on this machine.
    """
    session = request.session
    mode = session.get("mode", "local")
    ssh_host = session.get("ssh_host", "")
    ssh_user = session.get("ssh_user", "ubuntu")
    ssh_key = session.get("ssh_key_path", "")
    ssh_port = session.get("ssh_port", 22)
    remote_dir = session.get("remote_project_dir", "~/NEW_LICENTA")

    if mode == "remote" and ssh_host and ssh_key:
        # Run health checks on the remote host
        remote_script = (
            f"cd {remote_dir} && "
            f"source .venv/bin/activate 2>/dev/null; "
            f"source .env 2>/dev/null; "
            f"python3 -c \"\n"
            f"import json, os, subprocess, shutil\n"
            f"checks = []\n"
            f"# PostgreSQL\n"
            f"try:\n"
            f"    from discovery_module.db import database_from_env_configured\n"
            f"    db = database_from_env_configured(auto_setup=False)\n"
            f"    if db:\n"
            f"        db.list_scans(limit=1)\n"
            f"        checks.append(('PostgreSQL', True, 'Connected'))\n"
            f"        db.close()\n"
            f"    else:\n"
            f"        checks.append(('PostgreSQL', False, 'Cannot connect'))\n"
            f"except Exception as e:\n"
            f"    checks.append(('PostgreSQL', False, str(e)[:60]))\n"
            f"# RabbitMQ\n"
            f"try:\n"
            f"    import socket\n"
            f"    s = socket.create_connection(('localhost', 5672), timeout=3)\n"
            f"    s.close()\n"
            f"    checks.append(('RabbitMQ', True, 'Reachable'))\n"
            f"except Exception:\n"
            f"    checks.append(('RabbitMQ', False, 'Not reachable'))\n"
            f"# Redis\n"
            f"try:\n"
            f"    import redis as r\n"
            f"    c = r.Redis(host='localhost', port=6379, socket_connect_timeout=3)\n"
            f"    c.ping()\n"
            f"    c.close()\n"
            f"    checks.append(('Redis', True, 'Reachable'))\n"
            f"except Exception:\n"
            f"    checks.append(('Redis', False, 'Not reachable'))\n"
            f"# Celery\n"
            f"try:\n"
            f"    from celery_app import app as ca\n"
            f"    i = ca.control.inspect(timeout=3)\n"
            f"    p = i.ping()\n"
            f"    if p:\n"
            f"        checks.append(('Celery Workers', True, str(len(p))+' worker(s)'))\n"
            f"    else:\n"
            f"        checks.append(('Celery Workers', False, 'No workers'))\n"
            f"except Exception:\n"
            f"    checks.append(('Celery Workers', False, 'Cannot inspect'))\n"
            f"# Nmap\n"
            f"try:\n"
            f"    _nm = subprocess.run(['nmap','--version'], capture_output=True, text=True, timeout=5)\n"
            f"    if _nm.returncode == 0:\n"
            f"        _v = _nm.stdout.splitlines()[0][:50] if _nm.stdout else 'Available'\n"
            f"        checks.append(('Nmap', True, _v))\n"
            f"    else:\n"
            f"        checks.append(('Nmap', False, 'nmap --version failed'))\n"
            f"except Exception:\n"
            f"    checks.append(('Nmap', False, 'Not found'))\n"
            f"print(json.dumps(checks))\n"
            f"\""
        )
        cmd = [
            "ssh", "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=10",
            "-o", "BatchMode=yes",
            "-i", ssh_key,
            "-p", str(ssh_port),
            f"{ssh_user}@{ssh_host}",
            remote_script,
        ]
        try:
            result = await asyncio.to_thread(
                subprocess.run, cmd, capture_output=True, text=True, timeout=20
            )
            if result.returncode == 0:
                import json as _json
                checks = _json.loads(result.stdout.strip())
            else:
                checks = [("Remote SSH", False, result.stderr.strip()[:60] or "SSH failed")]
        except Exception as exc:
            checks = [("Remote SSH", False, str(exc)[:60])]
    else:
        # Local health checks
        checks = []

        # PostgreSQL
        db = _get_db()
        if db:
            try:
                db.list_scans(limit=1)
                checks.append(("PostgreSQL", True, "Connected"))
            except Exception as exc:
                checks.append(("PostgreSQL", False, str(exc)[:60]))
            finally:
                db.close()
        else:
            checks.append(("PostgreSQL", False, "Cannot connect"))

        # RabbitMQ
        try:
            import socket
            broker = os.environ.get("CELERY_BROKER_URL", "amqp://guest:guest@localhost:5672//")
            from urllib.parse import urlparse
            parsed = urlparse(broker)
            sock = socket.create_connection((parsed.hostname or "localhost", parsed.port or 5672), timeout=3)
            sock.close()
            checks.append(("RabbitMQ", True, "Reachable"))
        except Exception:
            checks.append(("RabbitMQ", False, "Not reachable"))

        # Redis
        try:
            import redis as redis_lib
            backend = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/0")
            r = redis_lib.Redis.from_url(backend, socket_connect_timeout=3)
            r.ping()
            r.close()
            checks.append(("Redis", True, "Reachable"))
        except Exception:
            checks.append(("Redis", False, "Not reachable"))

        # Celery workers
        try:
            from celery_app import app as celery_app
            inspector = celery_app.control.inspect(timeout=3)
            pings = inspector.ping()
            if pings:
                checks.append(("Celery Workers", True, f"{len(pings)} worker(s)"))
            else:
                checks.append(("Celery Workers", False, "No workers"))
        except Exception:
            checks.append(("Celery Workers", False, "Cannot inspect"))

        # Nmap — actually run it to confirm it works, not just check PATH
        try:
            nmap_result = subprocess.run(
                ["nmap", "--version"], capture_output=True, text=True, timeout=5
            )
            if nmap_result.returncode == 0:
                version_line = nmap_result.stdout.splitlines()[0] if nmap_result.stdout else "Available"
                checks.append(("Nmap", True, version_line[:50]))
            else:
                checks.append(("Nmap", False, "nmap --version failed"))
        except FileNotFoundError:
            checks.append(("Nmap", False, "Not found"))
        except Exception:
            checks.append(("Nmap", False, "Not available"))

    html_parts = []
    for name, ok, detail in checks:
        icon = "✔" if ok else "✘"
        color = "text-green-400" if ok else "text-red-400"
        html_parts.append(
            f'<div class="flex items-center justify-between py-2 border-b border-gray-700">'
            f'  <span class="text-gray-300">{name}</span>'
            f'  <span class="{color} font-mono text-sm">{icon} {detail}</span>'
            f'</div>'
        )

    return HTMLResponse("\n".join(html_parts))


# ── Live Scan Progress ────────────────────────────────────────────────────

@router.get("/scans/{scan_id}/progress", response_class=HTMLResponse)
async def scan_progress(scan_id: str, request: Request):
    """Return live scan progress stats as an HTMX HTML fragment.

    Reads directly from the underlying tables (discovery_host, discovery_port,
    crypto_algorithm_finding) so it reflects data as each IP completes —
    without waiting for the full scan to finish.
    """
    db = _get_db(request)
    if not db:
        return HTMLResponse('<span class="text-red-400">DB unavailable</span>')

    try:
        ph = db.placeholder

        row = db._fetchone(
            f"SELECT COUNT(*) FROM discovery_host WHERE scan_id = {ph} AND alive = TRUE",
            (scan_id,),
        )
        hosts_alive = (row[0] if row else 0) or 0

        row = db._fetchone(
            f"SELECT COUNT(*) FROM discovery_port WHERE scan_id = {ph} AND protocol = 'tcp' AND status = 'open'",
            (scan_id,),
        )
        tcp_open = (row[0] if row else 0) or 0

        row = db._fetchone(
            f"SELECT COUNT(*) FROM discovery_port WHERE scan_id = {ph} AND protocol = 'udp' AND status = 'open'",
            (scan_id,),
        )
        udp_open = (row[0] if row else 0) or 0

        row = db._fetchone(
            f"""SELECT COUNT(*) FROM crypto_algorithm_finding f
                JOIN crypto_analysis_run r ON f.run_id = r.id
                WHERE r.scan_id = {ph}""",
            (scan_id,),
        )
        findings = (row[0] if row else 0) or 0

        # Critical/High counts — need fetchall, use a direct cursor
        def _fetch_severity(scan_id: str) -> dict:
            cursor = db.conn.cursor()
            try:
                cursor.execute(
                    f"""SELECT f.kb_status, COUNT(*) FROM crypto_algorithm_finding f
                        JOIN crypto_analysis_run r ON f.run_id = r.id
                        WHERE r.scan_id = {ph} AND f.kb_status IN ('critical','high')
                        GROUP BY f.kb_status""",
                    (scan_id,),
                )
                return {r[0]: r[1] for r in cursor.fetchall()}
            finally:
                cursor.close()

        severity_counts = _fetch_severity(scan_id)
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)

        row = db._fetchone(
            f"SELECT status FROM discovery_scan WHERE id = {ph}",
            (scan_id,),
        )
        status = row[0] if row else "unknown"

    except Exception as exc:
        return HTMLResponse(f'<span class="text-red-400">Error: {exc}</span>')
    finally:
        db.close()

    status_color = "text-green-400" if status == "completed" else "text-yellow-400"

    return HTMLResponse(
        f'<div class="grid grid-cols-3 gap-3 text-center text-sm">'
        f'  <div class="bg-quw-darker rounded p-2">'
        f'    <div class="text-gray-400 text-xs mb-1">Hosts Alive</div>'
        f'    <div class="text-white font-bold text-lg">{hosts_alive}</div>'
        f'  </div>'
        f'  <div class="bg-quw-darker rounded p-2">'
        f'    <div class="text-gray-400 text-xs mb-1">TCP Open</div>'
        f'    <div class="text-white font-bold text-lg">{tcp_open}</div>'
        f'  </div>'
        f'  <div class="bg-quw-darker rounded p-2">'
        f'    <div class="text-gray-400 text-xs mb-1">UDP Open</div>'
        f'    <div class="text-white font-bold text-lg">{udp_open}</div>'
        f'  </div>'
        f'  <div class="bg-quw-darker rounded p-2">'
        f'    <div class="text-gray-400 text-xs mb-1">Findings</div>'
        f'    <div class="text-white font-bold text-lg">{findings}</div>'
        f'  </div>'
        f'  <div class="bg-quw-darker rounded p-2">'
        f'    <div class="text-gray-400 text-xs mb-1">Critical</div>'
        f'    <div class="text-red-400 font-bold text-lg">{critical}</div>'
        f'  </div>'
        f'  <div class="bg-quw-darker rounded p-2">'
        f'    <div class="text-gray-400 text-xs mb-1">High</div>'
        f'    <div class="text-orange-400 font-bold text-lg">{high}</div>'
        f'  </div>'
        f'  <div class="col-span-3 text-xs {status_color} mt-1">Status: {status}</div>'
        f'</div>'
    )
