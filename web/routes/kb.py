"""Knowledge Base management routes — view, edit, version."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

log = logging.getLogger(__name__)

from web.templating import templates

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

router = APIRouter()

# ── Helpers ───────────────────────────────────────────────────────────────

KB_PATTERN = re.compile(r"^knowledge_base_(\d+)\.json$")

# Local timezone (Europe/Bucharest UTC+3)
_LOCAL_OFFSET_SECONDS = 3 * 3600
_LOCAL_TZ = timezone(offset=__import__("datetime").timedelta(seconds=_LOCAL_OFFSET_SECONDS))


def _list_kb_files() -> List[Dict[str, Any]]:
    """Return metadata for all knowledge_base_*.json files, sorted by version."""
    result = []
    for f in PROJECT_ROOT.iterdir():
        m = KB_PATTERN.match(f.name)
        if m and f.is_file():
            version = int(m.group(1))
            stat = f.stat()
            result.append({
                "filename": f.name,
                "version": version,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=_LOCAL_TZ)
                               .strftime("%Y-%m-%d %H:%M"),
                "size_kb": round(stat.st_size / 1024, 1),
            })
    result.sort(key=lambda x: x["version"])
    return result


def _next_version() -> int:
    """Return the next available KB version number."""
    versions = [kb["version"] for kb in _list_kb_files()]
    return max(versions) + 1 if versions else 0


def _load_kb(filename: str) -> List[Dict[str, Any]]:
    """Load a KB file and return the entries list."""
    path = PROJECT_ROOT / filename
    if not path.is_file() or not KB_PATTERN.match(filename):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _save_kb(filename: str, entries: List[Dict[str, Any]]) -> None:
    """Save entries to a KB file."""
    path = PROJECT_ROOT / filename
    if not KB_PATTERN.match(filename):
        raise ValueError(f"Invalid KB filename: {filename}")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(entries, fh, indent=2, ensure_ascii=False)


def _kb_stats(entries: List[Dict[str, Any]]) -> Dict[str, int]:
    """Compute summary stats for a KB."""
    stats = {"total": len(entries), "critical": 0, "high": 0, "medium": 0, "low": 0}
    for e in entries:
        s = (e.get("status") or "").lower()
        if s in stats:
            stats[s] += 1
    return stats


def _get_session(request: Request) -> dict:
    return {
        "mode": request.session.get("mode", "local"),
        "use_ansible": request.session.get("use_ansible", False),
        "setup_complete": request.session.get("setup_complete", False),
        "ssh_host": request.session.get("ssh_host"),
    }


async def _sync_to_remote(request: Request, filename: str) -> str | None:
    """SCP a KB file to the remote VM.  Returns error string or None."""
    session = request.session
    if session.get("mode") != "remote":
        return None

    ssh_host = session.get("ssh_host", "")
    ssh_user = session.get("ssh_user", "ubuntu")
    ssh_key = session.get("ssh_key_path", "")
    ssh_port = str(session.get("ssh_port", 22))
    remote_dir = session.get("remote_project_dir", "~/NEW_LICENTA")

    if not ssh_host or not ssh_key:
        return "Remote sync skipped — SSH not configured."

    local_path = str(PROJECT_ROOT / filename)
    remote_path = f"{ssh_user}@{ssh_host}:{remote_dir}/{filename}"

    cmd = [
        "scp", "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        "-i", ssh_key, "-P", ssh_port,
        local_path, remote_path,
    ]
    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd,
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode != 0:
            err = result.stderr.strip() or "SCP failed"
            log.warning("KB sync to remote failed: %s", err)
            return f"Saved locally, but remote sync failed: {err}"
    except subprocess.TimeoutExpired:
        log.warning("KB sync to remote timed out")
        return "Saved locally, but remote sync timed out."
    except Exception as exc:
        log.warning("KB sync to remote error: %s", exc)
        return f"Saved locally, but remote sync error: {exc}"
    return None


# ── Main KB page ─────────────────────────────────────────────────────────

@router.get("/kb", response_class=HTMLResponse)
async def kb_page(
    request: Request,
    file: str = Query(None, alias="file"),
    search: str = Query("", alias="q"),
    filter_type: str = Query("", alias="type"),
    filter_status: str = Query("", alias="status"),
):
    session = _get_session(request)

    kb_files = _list_kb_files()
    if not kb_files:
        return templates.TemplateResponse(request, "kb.html", {
            "session": session,
            "kb_files": [],
            "current_file": None,
            "entries": [],
            "stats": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
            "types": [],
            "search": "",
            "filter_type": "",
            "filter_status": "",
            "error": "No knowledge base files found.",
        })

    # Default to the newest KB file
    if not file or not any(kb["filename"] == file for kb in kb_files):
        file = kb_files[-1]["filename"]

    entries = _load_kb(file)
    stats = _kb_stats(entries)

    # Collect unique types for filter dropdown
    types = sorted(set(e.get("type", "") for e in entries if e.get("type")))

    # Apply filters
    filtered = entries
    if search.strip():
        q = search.strip().lower()
        filtered = [
            e for e in filtered
            if q in (e.get("name") or "").lower()
            or q in (e.get("type") or "").lower()
            or q in (e.get("attack") or "").lower()
            or q in (e.get("oid") or "").lower()
        ]
    if filter_type:
        filtered = [e for e in filtered if e.get("type") == filter_type]
    if filter_status:
        filtered = [e for e in filtered if e.get("status") == filter_status]

    return templates.TemplateResponse(request, "kb.html", {
        "session": session,
        "kb_files": kb_files,
        "current_file": file,
        "entries": filtered,
        "all_entries_count": len(entries),
        "stats": stats,
        "types": types,
        "search": search,
        "filter_type": filter_type,
        "filter_status": filter_status,
        "error": None,
    })


# ── API: List KB files ───────────────────────────────────────────────────

@router.get("/api/kb/files", response_class=JSONResponse)
async def api_kb_files():
    return _list_kb_files()


# ── API: Get single entry ────────────────────────────────────────────────

@router.get("/api/kb/entry", response_class=JSONResponse)
async def api_kb_entry(
    file: str = Query(...),
    index: int = Query(...),
):
    entries = _load_kb(file)
    if 0 <= index < len(entries):
        return entries[index]
    return JSONResponse({"error": "Index out of range"}, status_code=404)


# ── API: Save (overwrite current file) ───────────────────────────────────

def _validate_entries(entries: list) -> Optional[str]:
    """Validate a list of KB entries. Returns error message or None."""
    if not isinstance(entries, list):
        return "Entries must be a list."
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return f"Entry {i} is not a dict."
        for field in ("type", "name", "status", "attack"):
            if not (entry.get(field) or "").strip():
                return f"Entry {i} ({entry.get('name', '?')}): missing required field '{field}'."
        if (entry.get("status") or "").lower() not in ("critical", "high", "medium", "low"):
            return f"Entry {i} ({entry.get('name', '?')}): status must be critical/high/medium/low."
    return None


@router.post("/api/kb/save", response_class=JSONResponse)
async def api_kb_save(request: Request):
    """Save the full entries array to the current KB file (overwrite)."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON."}, status_code=400)

    filename = body.get("file", "")
    entries = body.get("entries")

    if not filename or entries is None:
        return JSONResponse({"ok": False, "error": "Missing file or entries."}, status_code=400)
    if not KB_PATTERN.match(filename):
        return JSONResponse({"ok": False, "error": "Invalid filename."}, status_code=400)
    if not (PROJECT_ROOT / filename).is_file():
        return JSONResponse({"ok": False, "error": "File not found."}, status_code=400)

    err = _validate_entries(entries)
    if err:
        return JSONResponse({"ok": False, "error": err}, status_code=400)

    _save_kb(filename, entries)

    sync_err = await _sync_to_remote(request, filename)
    msg = f"Saved {len(entries)} entries to {filename}"
    if sync_err:
        return JSONResponse({"ok": True, "message": msg, "warning": sync_err})
    if request.session.get("mode") == "remote":
        msg += " (synced to remote)"
    return JSONResponse({"ok": True, "message": msg})


# ── API: Save as new version ─────────────────────────────────────────────

@router.post("/api/kb/save-as-new", response_class=JSONResponse)
async def api_kb_save_as_new(request: Request):
    """Save the entries array as a new versioned KB file."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON."}, status_code=400)

    filename = body.get("file", "")
    entries = body.get("entries")

    if not filename:
        return JSONResponse({"ok": False, "error": "Missing source file."}, status_code=400)
    if not KB_PATTERN.match(filename):
        return JSONResponse({"ok": False, "error": "Invalid filename."}, status_code=400)

    # If entries are provided, save them; otherwise copy the file on disk
    if entries is not None:
        err = _validate_entries(entries)
        if err:
            return JSONResponse({"ok": False, "error": err}, status_code=400)
    else:
        src_path = PROJECT_ROOT / filename
        if not src_path.is_file():
            return JSONResponse({"ok": False, "error": "Source file not found."}, status_code=400)
        entries = _load_kb(filename)

    new_version = _next_version()
    new_filename = f"knowledge_base_{new_version}.json"
    _save_kb(new_filename, entries)

    sync_err = await _sync_to_remote(request, new_filename)
    msg = f"Saved as {new_filename}"
    if sync_err:
        return JSONResponse({"ok": True, "message": msg, "new_file": new_filename, "warning": sync_err})
    if request.session.get("mode") == "remote":
        msg += " (synced to remote)"
    return JSONResponse({"ok": True, "message": msg, "new_file": new_filename})
