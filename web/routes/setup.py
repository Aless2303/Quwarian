"""Setup routes — landing page, mode selection, SSH, Ansible configuration."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Form, Request, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse

from web.templating import templates

router = APIRouter()

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _get_session(request: Request) -> dict:
    """Read deployment config from session."""
    return {
        "mode": request.session.get("mode"),  # "local" | "remote"
        "ssh_host": request.session.get("ssh_host"),
        "ssh_user": request.session.get("ssh_user", "ubuntu"),
        "ssh_key_path": request.session.get("ssh_key_path"),
        "ssh_port": request.session.get("ssh_port", 22),
        "remote_project_dir": request.session.get("remote_project_dir", "~/NEW_LICENTA"),
        "use_ansible": request.session.get("use_ansible", False),
        "ansible_inventory": request.session.get("ansible_inventory"),
        "setup_complete": request.session.get("setup_complete", False),
    }


# ── Landing Page ─────────────────────────────────────────────────────────

@router.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    session = _get_session(request)
    if session["setup_complete"]:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "landing.html")


# ── Mode Selection ───────────────────────────────────────────────────────

@router.post("/setup/mode", response_class=HTMLResponse)
async def select_mode(request: Request, mode: str = Form(...)):
    request.session["mode"] = mode
    request.session["setup_complete"] = False

    if mode == "local":
        return RedirectResponse(url="/setup/ansible", status_code=303)
    else:
        return RedirectResponse(url="/setup/ssh", status_code=303)


# ── SSH Configuration ────────────────────────────────────────────────────

@router.get("/setup/ssh", response_class=HTMLResponse)
async def ssh_form(request: Request):
    session = _get_session(request)
    if session["mode"] != "remote":
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "setup_ssh.html", {
        "session": session,
        "error": None,
    })


@router.post("/setup/ssh", response_class=HTMLResponse)
async def ssh_submit(
    request: Request,
    ssh_host: str = Form(...),
    ssh_user: str = Form("ubuntu"),
    ssh_key_path: str = Form(...),
    ssh_port: int = Form(22),
    remote_project_dir: str = Form("~/NEW_LICENTA"),
):
    # Validate key file exists locally
    key_path = Path(ssh_key_path).expanduser()
    if not key_path.is_file():
        return templates.TemplateResponse(request, "setup_ssh.html", {
            "session": _get_session(request),
            "error": f"SSH key file not found: {ssh_key_path}",
        })

    request.session["ssh_host"] = ssh_host
    request.session["ssh_user"] = ssh_user
    request.session["ssh_key_path"] = ssh_key_path
    request.session["ssh_port"] = ssh_port
    request.session["remote_project_dir"] = remote_project_dir

    return RedirectResponse(url="/setup/ssh/test", status_code=303)


@router.get("/setup/ssh/test", response_class=HTMLResponse)
async def ssh_test(request: Request):
    """Test SSH connectivity and show result."""
    session = _get_session(request)
    return templates.TemplateResponse(request, "setup_ssh_test.html", {
        "session": session,
    })


# ── Ansible Configuration ────────────────────────────────────────────────

@router.get("/setup/ansible", response_class=HTMLResponse)
async def ansible_form(request: Request):
    session = _get_session(request)
    # Read existing inventory if available
    inventory_path = PROJECT_ROOT / "ansible" / "inventory.yml"
    inventory_content = ""
    if inventory_path.is_file():
        inventory_content = inventory_path.read_text()
    return templates.TemplateResponse(request, "setup_ansible.html", {
        "session": session,
        "inventory_content": inventory_content,
        "error": None,
    })


@router.post("/setup/ansible", response_class=HTMLResponse)
async def ansible_submit(
    request: Request,
    use_ansible: str = Form("no"),
    ssh_key_path: Optional[str] = Form(None),
):
    if use_ansible == "yes":
        request.session["use_ansible"] = True
        if ssh_key_path and ssh_key_path.strip():
            request.session["ansible_ssh_key"] = ssh_key_path.strip()
            # Inject the key path into the inventory if not already present
            inventory_path = PROJECT_ROOT / "ansible" / "inventory.yml"
            if inventory_path.is_file():
                content = inventory_path.read_text()
                if "ansible_ssh_private_key_file" not in content:
                    # Add under all.vars
                    content = content.replace(
                        "ansible_user:",
                        f"ansible_ssh_private_key_file: {ssh_key_path.strip()}\n    ansible_user:",
                    )
                    inventory_path.write_text(content)
        return RedirectResponse(url="/setup/ansible/inventory", status_code=303)
    else:
        request.session["use_ansible"] = False
        request.session["setup_complete"] = True
        return RedirectResponse(url="/dashboard", status_code=303)


@router.get("/setup/ansible/inventory", response_class=HTMLResponse)
async def ansible_inventory_form(request: Request):
    session = _get_session(request)
    inventory_path = PROJECT_ROOT / "ansible" / "inventory.yml"
    inventory_content = ""
    if inventory_path.is_file():
        inventory_content = inventory_path.read_text()
    return templates.TemplateResponse(request, "setup_ansible_inventory.html", {
        "session": session,
        "inventory_content": inventory_content,
        "error": None,
    })


@router.post("/setup/ansible/inventory", response_class=HTMLResponse)
async def ansible_inventory_submit(
    request: Request,
    inventory_yaml: str = Form(...),
    ssh_key_path: Optional[str] = Form(None),
):
    # Save the SSH key path if provided
    if ssh_key_path and ssh_key_path.strip():
        request.session["ansible_ssh_key"] = ssh_key_path.strip()
        # Inject the key path into the inventory YAML if not already present
        if "ansible_ssh_private_key_file" not in inventory_yaml:
            inventory_yaml = inventory_yaml.replace(
                "ansible_user:",
                f"ansible_ssh_private_key_file: {ssh_key_path.strip()}\n    ansible_user:",
            )

    # Save the edited inventory
    inventory_path = PROJECT_ROOT / "ansible" / "inventory.yml"
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    inventory_path.write_text(inventory_yaml)
    request.session["ansible_inventory"] = str(inventory_path)
    return RedirectResponse(url="/setup/ansible/deploy", status_code=303)


@router.get("/setup/ansible/deploy", response_class=HTMLResponse)
async def ansible_deploy_page(request: Request):
    session = _get_session(request)
    return templates.TemplateResponse(request, "setup_ansible_deploy.html", {
        "session": session,
    })


@router.post("/setup/complete")
async def setup_complete(request: Request):
    request.session["setup_complete"] = True
    return RedirectResponse(url="/dashboard", status_code=303)


# ── Reset ─────────────────────────────────────────────────────────────────

@router.get("/setup/reset")
async def reset_setup_get(request: Request):
    """GET reset — useful when app is stuck in remote mode without VPN."""
    request.session.clear()
    return RedirectResponse(url="/", status_code=303)


@router.post("/setup/reset")
async def reset_setup(request: Request):
    request.session.clear()
    return RedirectResponse(url="/", status_code=303)
