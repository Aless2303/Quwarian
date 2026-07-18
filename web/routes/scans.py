"""Scan management routes — dashboard, new scan, active scans, previous scans."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from web.templating import templates

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

router = APIRouter()


def _probe_host_alive(ip: str, port: int | None = None) -> bool:
    """Best-effort liveness check for an IP shown in the Hosts tab.

    Tries a single ICMP echo first; if that fails (ICMP filtered) and a port is
    known, falls back to a short TCP connect. Returns False on any error so a
    manual entry never crashes the page — but the result is measured, not
    hardcoded.
    """
    import subprocess
    try:
        rc = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
        ).returncode
        if rc == 0:
            return True
    except Exception:
        pass
    if port:
        import socket
        try:
            with socket.create_connection((ip, int(port)), timeout=1.5):
                return True
        except Exception:
            return False
    return False


def _get_db(request: Request = None):
    """Return a Database instance (or None).

    In remote mode, connects to the master node's PostgreSQL via its
    SSH-reachable IP (the floating/public address from the session).
    """
    dsn_override = None
    if request is not None:
        mode = request.session.get("mode", "local")
        ssh_host = request.session.get("ssh_host")
        if mode == "remote" and ssh_host:
            import os
            user = os.getenv("DISCOVERY_DB_USER", "quwarian")
            pwd = os.getenv("DISCOVERY_DB_PASSWORD", "parola123")
            port = os.getenv("DISCOVERY_DB_PORT", "5432")
            db_name = os.getenv("DISCOVERY_DB_NAME", "quwarian_discovery")
            # connect_timeout=3: fail fast if VPN is down instead of hanging 30s
            dsn_override = f"postgresql://{user}:{pwd}@{ssh_host}:{port}/{db_name}?connect_timeout=3"

    from discovery_module.db import database_from_env_configured
    return database_from_env_configured(auto_setup=(dsn_override is None), dsn_override=dsn_override)


def _classify_db_error(exc: Exception, session: dict) -> str:
    """Return a human-readable DB error message without raw connection details."""
    msg = str(exc).lower()
    host = session.get("ssh_host", "the remote host")
    if "authentication failed" in msg or "password authentication" in msg:
        return (
            f"Database authentication failed for host {host}. "
            "The database user may not exist — run Initial Setup first."
        )
    if "connection refused" in msg:
        return (
            f"Connection refused by {host}:5432. "
            "The database service is not running — run Initial Setup or Start Celery."
        )
    if "could not connect" in msg or "connection to server" in msg or "connect_timeout" in msg:
        return (
            f"Cannot reach the database at {host}. "
            "Check that the host is reachable and the deployment is complete."
        )
    if "timeout" in msg:
        return f"Connection to {host} timed out. Host may be unreachable."
    return f"Database unavailable at {host}. Check deployment status."


def _get_session(request: Request) -> dict:
    return {
        "mode": request.session.get("mode", "local"),
        "use_ansible": request.session.get("use_ansible", False),
        "setup_complete": request.session.get("setup_complete", False),
        "ssh_host": request.session.get("ssh_host"),
    }


# ── Dashboard (Main Menu) ────────────────────────────────────────────────

@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    session = _get_session(request)
    if not session["setup_complete"]:
        return RedirectResponse(url="/", status_code=303)

    # Quick stats
    stats = {"total_scans": 0, "active_scans": 0, "completed_scans": 0}
    db_error = None
    try:
        db = _get_db(request)
    except Exception as e:
        db = None
        db_error = _classify_db_error(e, session)
    if db:
        try:
            scans = db.list_scans(limit=500)
            stats["total_scans"] = len(scans)
            stats["active_scans"] = sum(1 for s in scans if s.get("status") == "running")
            stats["completed_scans"] = sum(1 for s in scans if s.get("status") == "completed")
        except Exception as e:
            db_error = _classify_db_error(e, session)
        finally:
            db.close()
    elif not db_error and session.get("mode") == "remote":
        db_error = f"Cannot connect to remote database at {session.get('ssh_host')}"

    return templates.TemplateResponse(request, "dashboard.html", {
        "session": session,
        "stats": stats,
        "db_error": db_error,
    })


# ── New Scan ──────────────────────────────────────────────────────────────

@router.get("/scans/new", response_class=HTMLResponse)
async def new_scan_form(request: Request):
    session = _get_session(request)
    if not session["setup_complete"]:
        return RedirectResponse(url="/", status_code=303)

    from scripts.run_full_scan import ALL_MODULES
    from quwarian import SCAN_DEFAULTS
    from web.routes.kb import _list_kb_files

    return templates.TemplateResponse(request, "scan_new.html", {
        "session": session,
        "modules": ALL_MODULES,
        "defaults": SCAN_DEFAULTS,
        "kb_files": _list_kb_files(),
    })


@router.post("/scans/new", response_class=HTMLResponse)
async def new_scan_launch(request: Request):
    session = _get_session(request)
    if not session["setup_complete"]:
        return RedirectResponse(url="/", status_code=303)

    form = await request.form()
    targets = form.get("targets", "").strip()
    if not targets:
        from scripts.run_full_scan import ALL_MODULES
        from quwarian import SCAN_DEFAULTS
        from web.routes.kb import _list_kb_files
        return templates.TemplateResponse(request, "scan_new.html", {
            "session": session,
            "modules": ALL_MODULES,
            "defaults": SCAN_DEFAULTS,
            "kb_files": _list_kb_files(),
            "error": "Please specify at least one target.",
        })

    # Collect selected modules
    from scripts.run_full_scan import ALL_MODULES
    selected_modules = [m for m in ALL_MODULES if form.get(f"mod_{m}")]
    if not selected_modules:
        selected_modules = list(ALL_MODULES)

    # Collect scan parameters
    from quwarian import SCAN_DEFAULTS
    params = dict(SCAN_DEFAULTS)
    for key, default_val in SCAN_DEFAULTS.items():
        raw = form.get(key)
        if raw is not None and raw.strip():
            if isinstance(default_val, bool):
                params[key] = raw.lower() in ("true", "1", "on", "yes")
            elif isinstance(default_val, int):
                try:
                    params[key] = int(raw)
                except ValueError:
                    pass
            elif isinstance(default_val, float):
                try:
                    params[key] = float(raw)
                except ValueError:
                    pass
            else:
                params[key] = raw

    # Check bool checkboxes that are "off" when unchecked
    for key, default_val in SCAN_DEFAULTS.items():
        if isinstance(default_val, bool):
            if form.get(key) is None and key.startswith("no_"):
                params[key] = False
            elif form.get(key) is None and key == "use_celery":
                params[key] = False

    # Carry the scan name through to params so launch_scan receives it
    scan_name = form.get("scan_name", "").strip()
    if scan_name:
        params["scope_note"] = scan_name

    # Carry the selected KB filename through to params
    kb_filename = form.get("kb_filename", "").strip()
    if kb_filename:
        params["crypto_kb_path"] = kb_filename

    # Carry optional upfront credentialed inspection (Flow 2): a JSON list of
    # per-host targets, each with its own SSH credentials. Built client-side by
    # the dynamic "add host" rows and submitted in this hidden field.
    inspect_targets_raw = form.get("inspect_targets_json", "").strip()
    if inspect_targets_raw:
        try:
            entries = json.loads(inspect_targets_raw)
        except (ValueError, TypeError):
            entries = []
        clean = []
        for entry in entries if isinstance(entries, list) else []:
            ip = str(entry.get("ip", "")).strip()
            if not ip:
                continue
            if not (entry.get("key_path") or entry.get("key_data") or entry.get("password")):
                continue
            clean.append({
                "ip": ip,
                "username": (entry.get("username") or "ubuntu").strip(),
                "port": str(entry.get("port") or "22").strip(),
                "key_path": (entry.get("key_path") or "").strip() or None,
                "key_data": (entry.get("key_data") or "").strip() or None,
                "password": (entry.get("password") or "").strip() or None,
            })
        if clean:
            params["inspect_targets_json"] = json.dumps(clean)

    return templates.TemplateResponse(request, "scan_launched.html", {
        "session": session,
        "targets": targets,
        "modules": selected_modules,
        "params": params,
    })


# ── Active Scans ──────────────────────────────────────────────────────────

@router.get("/scans/active", response_class=HTMLResponse)
async def active_scans(request: Request):
    session = _get_session(request)
    if not session["setup_complete"]:
        return RedirectResponse(url="/", status_code=303)

    scans = []
    error = None
    db = _get_db(request)
    if db:
        try:
            all_scans = db.list_scans(limit=50)
            scans = [s for s in all_scans if s.get("status") in ("running", None)]
        except Exception as exc:
            error = str(exc)
        finally:
            db.close()
    else:
        error = "Cannot connect to database."

    return templates.TemplateResponse(request, "scans_active.html", {
        "session": session,
        "scans": scans,
        "error": error,
    })


# ── Previous Scans ────────────────────────────────────────────────────────

@router.get("/scans/previous", response_class=HTMLResponse)
async def previous_scans(
    request: Request,
    search: str = Query("", alias="q"),
):
    session = _get_session(request)
    if not session["setup_complete"]:
        return RedirectResponse(url="/", status_code=303)

    scans = []
    error = None
    db = _get_db(request)
    if db:
        try:
            scans = db.list_scans(limit=100)
            # Compute UDP open count from port data when the DB field is NULL
            cursor = db.conn.cursor()
            try:
                for s in scans:
                    if s.get("udp_open_count") is None:
                        cursor.execute(
                            f"SELECT COUNT(*) FROM discovery_port "
                            f"WHERE scan_id = {db.placeholder} AND protocol = 'udp' AND status = 'open'",
                            (s["id"],),
                        )
                        count = cursor.fetchone()[0]
                        s["udp_open_count"] = count if count else None
            finally:
                cursor.close()
            if search.strip():
                needle = search.strip().lower()
                scans = [
                    s for s in scans
                    if needle in str(s.get("target_input", "")).lower()
                    or needle in str(s.get("created_at", "")).lower()
                    or needle in str(s.get("id", "")).lower()
                    or needle in str(s.get("scope_note", "")).lower()
                ]
        except Exception as exc:
            error = str(exc)
        finally:
            db.close()
    else:
        error = "Cannot connect to database."

    return templates.TemplateResponse(request, "scans_previous.html", {
        "session": session,
        "scans": scans,
        "search": search,
        "error": error,
    })


# ── Scan Detail ───────────────────────────────────────────────────────────

@router.get("/scans/{scan_id}", response_class=HTMLResponse)
async def scan_detail(request: Request, scan_id: str):
    session = _get_session(request)

    # Query params for pagination and filtering
    page_ports = int(request.query_params.get("page_ports", 1))
    page_crypto = int(request.query_params.get("page_crypto", 1))
    per_page = int(request.query_params.get("per_page", 50))
    filter_ip = request.query_params.get("filter_ip", "").strip()
    filter_protocol = request.query_params.get("filter_protocol", "").strip()
    filter_status = request.query_params.get("filter_status", "").strip()
    filter_severity = request.query_params.get("filter_severity", "").strip()
    filter_service = request.query_params.get("filter_service", "").strip()
    search_q = request.query_params.get("search", "").strip()

    db = _get_db(request)
    if not db:
        return templates.TemplateResponse(request, "scan_detail.html", {
            "session": session,
            "scan": None,
            "error": "Cannot connect to database.",
        })

    try:
        scan = db.get_scan_by_id(scan_id)
        if not scan:
            return templates.TemplateResponse(request, "scan_detail.html", {
                "session": session,
                "scan": None,
                "error": "Scan not found.",
            })

        # ── Hosts (with alive field) ──
        hosts = db.list_hosts(scan_id)
        # Add alive field from DB (list_hosts doesn't include it)
        cursor = db.conn.cursor()
        try:
            cursor.execute(
                f"SELECT id, alive FROM discovery_host WHERE scan_id = {db.placeholder}",
                (scan_id,),
            )
            alive_map = {str(row[0]): row[1] for row in cursor.fetchall()}
        finally:
            cursor.close()
        for h in hosts:
            h["alive"] = alive_map.get(h["id"], False)
        alive_count = sum(1 for h in hosts if h.get("alive"))

        # ── Build host_id → ip_address map for joins ──
        host_ip_map = {h["id"]: h["ip_address"] for h in hosts}

        # ── Ports (with IP + service via JOINs) ──
        cursor = db.conn.cursor()
        try:
            cursor.execute(
                f"""SELECT p.id, p.host_id, h.ip_address, p.protocol, p.port, p.status,
                           COALESCE(s.service_hint, '') as service
                    FROM discovery_port p
                    JOIN discovery_host h ON p.host_id = h.id
                    LEFT JOIN (
                        SELECT DISTINCT ON (port_id) port_id, service_hint
                        FROM discovery_service_banner
                        WHERE scan_id = {db.placeholder}
                        ORDER BY port_id
                    ) s ON s.port_id = p.id
                    WHERE p.scan_id = {db.placeholder}
                    ORDER BY h.ip_address, p.protocol, p.port""",
                (scan_id, scan_id),
            )
            all_ports = [
                {
                    "id": str(row[0]),
                    "host_id": str(row[1]),
                    "ip_address": row[2],
                    "protocol": row[3],
                    "port": row[4],
                    "status": row[5],
                    "service": row[6] or "",
                }
                for row in cursor.fetchall()
            ]
        except Exception:
            # Fallback if discovery_service_banner table doesn't exist
            cursor = db.conn.cursor()
            cursor.execute(
                f"""SELECT p.id, p.host_id, h.ip_address, p.protocol, p.port, p.status
                    FROM discovery_port p
                    JOIN discovery_host h ON p.host_id = h.id
                    WHERE p.scan_id = {db.placeholder}
                    ORDER BY h.ip_address, p.protocol, p.port""",
                (scan_id,),
            )
            all_ports = [
                {
                    "id": str(row[0]),
                    "host_id": str(row[1]),
                    "ip_address": row[2],
                    "protocol": row[3],
                    "port": row[4],
                    "status": row[5],
                    "service": "",
                }
                for row in cursor.fetchall()
            ]
        finally:
            cursor.close()

        # Sort by NUMERIC IP octets (not lexicographic) so 10.0.10.19 comes
        # before 10.0.10.178 in the UI, then by protocol and port. Done in
        # Python to stay DB-agnostic (Postgres ::inet vs SQLite differ).
        def _ip_key(rec):
            try:
                return tuple(int(o) for o in str(rec.get("ip_address") or "").split("."))
            except Exception:
                return (0, 0, 0, 0)
        all_ports.sort(key=lambda r: (_ip_key(r), r.get("protocol") or "", r.get("port") or 0))

        # ── Fill the Service column generically (no infra hardcoding) ─────────
        # Priority: nmap -sV result (product/name) → well-known port label → IANA
        # name. This labels the common ports (22→SSH, 443→HTTPS, …) instead of
        # leaving them blank; truly unknown high ports stay '—' honestly.
        try:
            from report_generator.enrichment import WELL_KNOWN_SERVICES
        except Exception:
            WELL_KNOWN_SERVICES = {}
        nmap_map = {}
        try:
            for n in db.list_nmap_services_for_scan(scan_id):
                nmap_map[(n.get("ip_address"), n.get("port"), (n.get("protocol") or "tcp").lower())] = n
        except Exception:
            nmap_map = {}

        import socket as _socket
        for p in all_ports:
            if p.get("service"):
                continue
            ip_a, prt, proto = p["ip_address"], p["port"], (p["protocol"] or "tcp").lower()
            label = ""
            nm = nmap_map.get((ip_a, prt, proto))
            if nm:
                name = nm.get("service_product") or nm.get("service_name")
                if name:
                    ver = nm.get("service_version")
                    label = f"{name} {ver}".strip() if ver else name
            if not label:
                label = WELL_KNOWN_SERVICES.get((prt, proto), "")
            if not label:
                try:
                    label = _socket.getservbyport(int(prt), proto)
                except Exception:
                    label = ""
            p["service"] = label

        total_ports = len(all_ports)

        # Compute UDP open count from port data
        udp_open_count = sum(1 for p in all_ports if p["protocol"] == "udp" and p["status"] == "open")
        tcp_open_count = scan.get("tcp_open_count") or sum(
            1 for p in all_ports if p["protocol"] == "tcp" and p["status"] == "open"
        )

        # Apply filters to ports
        filtered_ports = all_ports
        if filter_ip:
            filtered_ports = [p for p in filtered_ports if filter_ip in p["ip_address"]]
        if filter_protocol:
            filtered_ports = [p for p in filtered_ports if p["protocol"] == filter_protocol]
        if filter_status:
            filtered_ports = [p for p in filtered_ports if p["status"] == filter_status]
        if search_q:
            q = search_q.lower()
            filtered_ports = [p for p in filtered_ports
                              if q in p["ip_address"].lower()
                              or q in str(p["port"])
                              or q in p["protocol"].lower()
                              or q in p["status"].lower()
                              or q in p["service"].lower()]

        filtered_ports_count = len(filtered_ports)
        total_port_pages = max(1, (filtered_ports_count + per_page - 1) // per_page)
        page_ports = max(1, min(page_ports, total_port_pages))
        ports_slice = filtered_ports[(page_ports - 1) * per_page : page_ports * per_page]

        # Collect unique values for filter dropdowns
        port_ips = sorted(set(p["ip_address"] for p in all_ports))
        port_protocols = sorted(set(p["protocol"] for p in all_ports))
        port_statuses = sorted(set(p["status"] for p in all_ports))

        # ── Crypto findings (with port number) ──
        crypto_runs = db.list_crypto_analysis_runs(scan_id)
        all_findings = []
        severity_counts = {}
        if crypto_runs:
            run_id = str(crypto_runs[0].get("id", ""))
            all_findings = db.list_crypto_findings(run_id)
            # Resolve port numbers and protocol from port_id
            if all_findings:
                port_ids = set(f.get("port_id") for f in all_findings if f.get("port_id"))
                port_info_map = {}  # port_id → (port_num, protocol)
                if port_ids:
                    cursor = db.conn.cursor()
                    try:
                        # Build IN clause
                        placeholders = ", ".join([db.placeholder] * len(port_ids))
                        cursor.execute(
                            f"SELECT id, port, protocol FROM discovery_port WHERE id IN ({placeholders})",
                            list(port_ids),
                        )
                        port_info_map = {str(row[0]): (row[1], row[2]) for row in cursor.fetchall()}
                    finally:
                        cursor.close()

                # Well-known port → service label (subset used for display)
                from report_generator.enrichment import WELL_KNOWN_SERVICES

                for f in all_findings:
                    pid = f.get("port_id")
                    port_num, proto = port_info_map.get(pid, (None, None)) if pid else (None, None)
                    f["port"] = port_num
                    f["protocol"] = proto
                    # Enrich service_type using well-known port map
                    svc = f.get("service_type") or ""
                    if port_num is not None and proto:
                        label = WELL_KNOWN_SERVICES.get((port_num, proto.lower()))
                        if label:
                            f["service_type"] = label
                    sev = f.get("kb_status") or "unknown"
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # Merge analyst-entered manual findings into the findings table + Hosts,
        # so they appear like the automatic findings (paginate / filter / expand).
        try:
            _manual_rows = db.list_manual_findings(scan_id)
        except Exception:
            _manual_rows = []
        if _manual_rows:
            import os as _os3
            from crypto_analysis.kb_lookup import KnowledgeBase as _KB
            _kbobj = None
            try:
                _kbn = (scan.get("kb_filename") if scan else None) or "knowledge_base_0.json"
                _kbp = _os3.path.join(str(PROJECT_ROOT), _kbn)
                if not _os3.path.exists(_kbp):
                    _kbp = _os3.path.join(str(PROJECT_ROOT), "knowledge_base_0.json")
                _kbobj = _KB.from_file(_kbp)
            except Exception:
                _kbobj = None
            _host_ips = {h.get("ip_address") for h in hosts}
            # IPs proven alive by a successful credentialed inspection: logging in
            # over SSH is definitive proof the host is up, even when the UI host
            # cannot reach it directly (internal lab IP).
            _inspected_alive = set()
            try:
                for _r in db.list_host_inspection_runs(scan_id):
                    if _r.get("reachable"):
                        _inspected_alive.add(_r.get("ip_address"))
            except Exception:
                pass
            for m in _manual_rows:
                entry = _kbobj.lookup(m.get("canonical_name") or "") if _kbobj else None
                reco = (m.get("recommendation") or "").strip()
                kb_adv = None
                if entry:
                    a = entry.advice.get("server") or entry.advice.get("general")
                    kb_adv = a.recommendation if a else None
                sev = m.get("severity") or (entry.status if entry else None)
                all_findings.append({
                    "canonical_name": m.get("canonical_name"),
                    "kb_status": sev,
                    "kb_type": entry.type if entry else None,
                    "kb_attack": m.get("attack_vector") or (entry.attack if entry else None),
                    "oid": m.get("oid") or (entry.oid if entry else None),
                    "ip_address": m.get("ip_address") or "",
                    "port": m.get("port"),
                    "protocol": m.get("protocol"),
                    "service_type": m.get("service_type") or "",
                    "service_name": m.get("service_type") or None,
                    "algorithm_role": m.get("algorithm_role"),
                    "contextual_advice": reco or kb_adv,
                    "advice": kb_adv,
                    "in_kb": entry is not None,
                    "is_manual": True,
                    # Identifier + editor prefill. Prefill mirrors the CURRENTLY
                    # displayed text (so an edit starts from real content): the
                    # analyst's own value when present, else the KB-enriched text.
                    "manual_id": m.get("id"),
                    "edit_severity": sev or "",
                    "edit_attack_vector": m.get("attack_vector") or (entry.attack if entry else "") or "",
                    "edit_recommendation": reco or kb_adv or "",
                    "edit_algorithm_role": m.get("algorithm_role") or "",
                    "edit_oid": m.get("oid") or (entry.oid if entry else "") or "",
                })
                severity_counts[sev or "unknown"] = severity_counts.get(sev or "unknown", 0) + 1
                _mip = m.get("ip_address")
                if _mip and _mip not in _host_ips:
                    # Alive if a credentialed inspection logged in (definitive), or
                    # a direct probe succeeds. A failed probe only means "not
                    # reachable from the UI host" (e.g. internal lab IP), NOT
                    # confirmed dead -> report unknown (None), not a misleading ✘.
                    if _mip in _inspected_alive or _probe_host_alive(_mip, m.get("port")):
                        _alive = True
                    else:
                        _alive = None
                    hosts.append({
                        "ip_address": _mip, "hostname": "(manual)", "alive": _alive,
                    })
                    _host_ips.add(_mip)

        # ── Analyst overrides for automatic findings (edited text/severity) ──
        override_index = {}
        try:
            for o in db.list_finding_overrides(scan_id):
                override_index[(o.get("ip_address") or "", o.get("port"), o.get("canonical_name") or "")] = o
        except Exception:
            override_index = {}
        if override_index:
            for f in all_findings:
                if f.get("is_manual"):
                    continue
                o = override_index.get((f.get("ip_address") or "", f.get("port"), f.get("canonical_name") or ""))
                if not o:
                    continue
                if o.get("severity"):
                    f["kb_status"] = o["severity"]
                if o.get("attack_vector"):
                    f["kb_attack"] = o["attack_vector"]
                if o.get("recommendation"):
                    f["contextual_advice"] = o["recommendation"]
                if o.get("algorithm_role"):
                    f["algorithm_role"] = o["algorithm_role"]
                f["is_overridden"] = True

        # Recompute severity counts from the merged + overridden set so the
        # summary cards stay consistent with what the table shows.
        severity_counts = {}
        for f in all_findings:
            sev = f.get("kb_status") or "unknown"
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        total_findings = len(all_findings)

        # Apply filters to findings
        filtered_findings = all_findings
        if filter_ip:
            filtered_findings = [f for f in filtered_findings if filter_ip in (f.get("ip_address") or "")]
        if filter_severity:
            filtered_findings = [f for f in filtered_findings if f.get("kb_status") == filter_severity]
        if filter_service:
            filtered_findings = [f for f in filtered_findings if f.get("service_type") == filter_service]
        if search_q:
            q = search_q.lower()
            filtered_findings = [f for f in filtered_findings
                                 if q in (f.get("canonical_name") or "").lower()
                                 or q in (f.get("ip_address") or "").lower()
                                 or q in (f.get("service_type") or "").lower()
                                 or q in (f.get("kb_status") or "").lower()
                                 or q in str(f.get("port") or "")]

        filtered_findings_count = len(filtered_findings)
        total_finding_pages = max(1, (filtered_findings_count + per_page - 1) // per_page)
        page_crypto = max(1, min(page_crypto, total_finding_pages))
        findings_slice = filtered_findings[(page_crypto - 1) * per_page : page_crypto * per_page]

        # ── Enrich the visible slice with KB advice + host-inspection context ──
        # Reuses the same enrichment as the HTML report (attack vector,
        # recommendation, detected runtime/version/exposure, validated or
        # sequenced remediation) so the web tab can show expandable details.
        try:
            import os as _os
            from crypto_analysis.kb_lookup import KnowledgeBase
            from report_generator.enrichment import enrich_finding

            kb_name = (scan.get("kb_filename") if scan else None) or "knowledge_base_0.json"
            kb_path = _os.path.join(str(PROJECT_ROOT), kb_name)
            if not _os.path.exists(kb_path):
                kb_path = _os.path.join(str(PROJECT_ROOT), "knowledge_base_0.json")
            _kb = KnowledgeBase.from_file(kb_path)

            insp_index = {}
            try:
                for r in db.list_host_inspection_services(scan_id):
                    insp_index[(r["ip_address"], (r.get("protocol") or "tcp").lower(), r.get("port"))] = r
            except Exception:
                insp_index = {}

            for f in findings_slice:
                if f.get("is_manual"):
                    continue  # already fully built when merged
                entry = _kb.lookup(f.get("canonical_name") or "")
                if entry is not None:
                    f["oid"] = entry.oid
                    adv = entry.advice.get("server") or entry.advice.get("general")
                    f["advice"] = adv.recommendation if adv else None
                enrich_finding(f, host_inspection=insp_index or None,
                               overrides=override_index or None)
                # Inline-editor prefill: seed the form with the CURRENTLY-DISPLAYED
                # text (post-enrichment), so an edit starts from the real content,
                # not an empty box.
                _o = override_index.get(
                    (f.get("ip_address") or "", f.get("port"), f.get("canonical_name") or "")
                ) or {}
                f["edit_severity"] = _o.get("severity") or f.get("kb_status") or ""
                f["edit_attack_vector"] = _o.get("attack_vector") or f.get("kb_attack") or ""
                f["edit_recommendation"] = (
                    _o.get("recommendation") or f.get("contextual_advice") or f.get("advice") or ""
                )
                f["edit_algorithm_role"] = _o.get("algorithm_role") or f.get("algorithm_role") or ""
        except Exception:
            pass

        # Collect unique values for filter dropdowns
        finding_ips = sorted(set(f.get("ip_address", "") for f in all_findings if f.get("ip_address")))
        finding_severities = sorted(set(f.get("kb_status", "") for f in all_findings if f.get("kb_status")))
        finding_services = sorted(set(f.get("service_type", "") for f in all_findings if f.get("service_type")))

        # Manual findings (analyst-entered) + KB algorithm names for the
        # "Add Manual Finding" form (collected while db is still open).
        try:
            manual_findings = db.list_manual_findings(scan_id)
        except Exception:
            manual_findings = []
        kb_algorithms = []
        try:
            import os as _os2
            from crypto_analysis.kb_lookup import KnowledgeBase
            kbn = (scan.get("kb_filename") if scan else None) or "knowledge_base_0.json"
            kbp = _os2.path.join(str(PROJECT_ROOT), kbn)
            if not _os2.path.exists(kbp):
                kbp = _os2.path.join(str(PROJECT_ROOT), "knowledge_base_0.json")
            kb_algorithms = sorted(KnowledgeBase.from_file(kbp)._index.keys())
        except Exception:
            kb_algorithms = []

    except Exception as exc:
        return templates.TemplateResponse(request, "scan_detail.html", {
            "session": session,
            "scan": None,
            "error": str(exc),
        })
    finally:
        db.close()

    return templates.TemplateResponse(request, "scan_detail.html", {
        "session": session,
        "scan": scan,
        "hosts": hosts,
        "ports": ports_slice,
        "total_ports": total_ports,
        "filtered_ports_count": filtered_ports_count,
        "alive_count": alive_count,
        "findings": findings_slice,
        "total_findings": total_findings,
        "filtered_findings_count": filtered_findings_count,
        "severity_counts": severity_counts,
        "tcp_open_count": tcp_open_count,
        "udp_open_count": udp_open_count,
        # Pagination
        "page_ports": page_ports,
        "page_crypto": page_crypto,
        "total_port_pages": total_port_pages,
        "total_finding_pages": total_finding_pages,
        "per_page": per_page,
        # Filters
        "filter_ip": filter_ip,
        "filter_protocol": filter_protocol,
        "filter_status": filter_status,
        "filter_severity": filter_severity,
        "filter_service": filter_service,
        "search_q": search_q,
        # Filter options
        "port_ips": port_ips,
        "port_protocols": port_protocols,
        "port_statuses": port_statuses,
        "finding_ips": finding_ips,
        "finding_severities": finding_severities,
        "finding_services": finding_services,
        "manual_findings": manual_findings,
        "kb_algorithms": kb_algorithms,
        "error": None,
    })
