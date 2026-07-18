"""Quwarian Web — FastAPI application."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

# Ensure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from web.routes import setup, scans, api, kb  # noqa: E402

_WEB_DIR = Path(__file__).resolve().parent

app = FastAPI(title="Quwarian", docs_url=None, redoc_url=None)

# Session middleware for storing deployment mode across requests
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ.get("QUWARIAN_SECRET_KEY", "quwarian-dev-key-change-in-prod"),
)

# Static files (logo, css, js)
app.mount("/static", StaticFiles(directory=str(_WEB_DIR / "static")), name="static")

# Serve generated reports for browser download
_REPORTS_DIR = PROJECT_ROOT / "reports"
_REPORTS_DIR.mkdir(exist_ok=True)
app.mount("/reports", StaticFiles(directory=str(_REPORTS_DIR)), name="reports")

# Register route modules
app.include_router(setup.router)
app.include_router(scans.router)
app.include_router(api.router)
app.include_router(kb.router)
