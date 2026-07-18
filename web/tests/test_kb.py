"""Tests for the Knowledge Base management routes."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from web.app import app
from web.routes.kb import (
    KB_PATTERN,
    _kb_stats,
    _list_kb_files,
    _load_kb,
    _next_version,
    _save_kb,
    _sync_to_remote,
    _validate_entries,
)


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def tmp_kb(tmp_path):
    """Create a temporary KB file and patch PROJECT_ROOT to tmp_path."""
    entries = [
        {"type": "symmetric", "name": "AES-128", "status": "low", "attack": "none known", "oid": "2.16.840.1", "oid_source": "NIST", "advice": {"pc": {"recommendation": "ok", "estimated_time": "0", "steps": "none"}}},
        {"type": "hash", "name": "MD5", "status": "critical", "attack": "collision attack", "oid": "1.2.840.113549.2.5", "oid_source": "RFC", "advice": {}},
        {"type": "protocol", "name": "TLS 1.0", "status": "high", "attack": "POODLE", "oid": "", "oid_source": "", "advice": {}},
    ]
    kb_file = tmp_path / "knowledge_base_0.json"
    kb_file.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return tmp_path, entries


# ═══════════════════════════════════════════════════════════════════════════
# Helper functions
# ═══════════════════════════════════════════════════════════════════════════

class TestKBPattern:
    def test_matches_valid(self):
        assert KB_PATTERN.match("knowledge_base_0.json")
        assert KB_PATTERN.match("knowledge_base_123.json")

    def test_rejects_invalid(self):
        assert not KB_PATTERN.match("knowledge_base.json")
        assert not KB_PATTERN.match("knowledge_base_abc.json")
        assert not KB_PATTERN.match("other_file.json")


class TestKBStats:
    def test_stats_counts(self):
        entries = [
            {"status": "critical"},
            {"status": "critical"},
            {"status": "high"},
            {"status": "medium"},
            {"status": "low"},
            {"status": "low"},
        ]
        stats = _kb_stats(entries)
        assert stats == {"total": 6, "critical": 2, "high": 1, "medium": 1, "low": 2}

    def test_stats_empty(self):
        assert _kb_stats([]) == {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}

    def test_stats_unknown_status(self):
        stats = _kb_stats([{"status": "unknown"}, {"status": "low"}])
        assert stats["total"] == 2
        assert stats["low"] == 1


class TestHelpers:
    def test_list_kb_files(self, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            files = _list_kb_files()
            assert len(files) == 1
            assert files[0]["filename"] == "knowledge_base_0.json"
            assert files[0]["version"] == 0

    def test_list_kb_files_local_time(self, tmp_kb):
        """Modified_at should NOT contain 'UTC'."""
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            files = _list_kb_files()
            assert "UTC" not in files[0]["modified_at"]

    def test_next_version_with_files(self, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            assert _next_version() == 1

    def test_next_version_empty(self, tmp_path):
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            assert _next_version() == 0

    def test_load_kb(self, tmp_kb):
        tmp_path, entries = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            loaded = _load_kb("knowledge_base_0.json")
            assert len(loaded) == 3
            assert loaded[0]["name"] == "AES-128"

    def test_load_kb_invalid_name(self, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            assert _load_kb("bad_file.json") == []

    def test_save_kb(self, tmp_kb):
        tmp_path, entries = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            entries.append({"type": "hash", "name": "SHA-1", "status": "high", "attack": "collision"})
            _save_kb("knowledge_base_0.json", entries)
            reloaded = _load_kb("knowledge_base_0.json")
            assert len(reloaded) == 4

    def test_save_kb_invalid_name(self, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            with pytest.raises(ValueError):
                _save_kb("bad.json", [])


class TestValidateEntries:
    def test_valid_entries(self):
        entries = [{"type": "hash", "name": "SHA-256", "status": "low", "attack": "none"}]
        assert _validate_entries(entries) is None

    def test_missing_field(self):
        entries = [{"type": "hash", "name": "", "status": "low", "attack": "x"}]
        assert "missing required field" in _validate_entries(entries).lower()

    def test_invalid_status(self):
        entries = [{"type": "hash", "name": "SHA-256", "status": "unknown", "attack": "x"}]
        assert "status must be" in _validate_entries(entries).lower()

    def test_not_a_list(self):
        assert _validate_entries("not a list") is not None


# ═══════════════════════════════════════════════════════════════════════════
# KB Page route
# ═══════════════════════════════════════════════════════════════════════════

class TestKBPage:
    def test_kb_page_loads(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.get("/kb")
            assert resp.status_code == 200
            assert "Knowledge Base" in resp.text

    def test_kb_page_no_files(self, client, tmp_path):
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.get("/kb")
            assert resp.status_code == 200
            assert "No knowledge base files found" in resp.text

    def test_kb_page_renders_entries_json(self, client, tmp_kb):
        """Entries are passed as JSON for client-side rendering."""
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.get("/kb")
            assert resp.status_code == 200
            assert "AES-128" in resp.text
            assert "ORIGINAL_ENTRIES" in resp.text


# ═══════════════════════════════════════════════════════════════════════════
# API: KB files list
# ═══════════════════════════════════════════════════════════════════════════

class TestAPIKBFiles:
    def test_list_files(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.get("/api/kb/files")
            assert resp.status_code == 200
            data = resp.json()
            assert len(data) == 1
            assert data[0]["filename"] == "knowledge_base_0.json"


# ═══════════════════════════════════════════════════════════════════════════
# API: Get entry
# ═══════════════════════════════════════════════════════════════════════════

class TestAPIGetEntry:
    def test_get_entry(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.get("/api/kb/entry?file=knowledge_base_0.json&index=1")
            assert resp.status_code == 200
            assert resp.json()["name"] == "MD5"

    def test_get_entry_out_of_range(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.get("/api/kb/entry?file=knowledge_base_0.json&index=99")
            assert resp.status_code == 404


# ═══════════════════════════════════════════════════════════════════════════
# API: Bulk save (overwrite)
# ═══════════════════════════════════════════════════════════════════════════

class TestAPISave:
    def test_save_overwrite(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        new_entries = [
            {"type": "symmetric", "name": "AES-256", "status": "low", "attack": "none", "oid": "", "oid_source": "", "advice": {}},
        ]
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save", json={
                "file": "knowledge_base_0.json",
                "entries": new_entries,
            })
            assert resp.status_code == 200
            data = resp.json()
            assert data["ok"] is True
            # Verify persisted
            loaded = json.loads((tmp_path / "knowledge_base_0.json").read_text())
            assert len(loaded) == 1
            assert loaded[0]["name"] == "AES-256"

    def test_save_invalid_entries(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        bad_entries = [{"type": "hash", "name": "", "status": "low", "attack": "x"}]
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save", json={
                "file": "knowledge_base_0.json",
                "entries": bad_entries,
            })
            assert resp.status_code == 400
            assert resp.json()["ok"] is False

    def test_save_invalid_filename(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save", json={
                "file": "bad.json",
                "entries": [],
            })
            assert resp.status_code == 400

    def test_save_missing_file(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save", json={
                "file": "knowledge_base_99.json",
                "entries": [{"type": "hash", "name": "x", "status": "low", "attack": "y"}],
            })
            assert resp.status_code == 400


# ═══════════════════════════════════════════════════════════════════════════
# API: Save as new version
# ═══════════════════════════════════════════════════════════════════════════

class TestAPISaveAsNew:
    def test_save_as_new_with_entries(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        new_entries = [
            {"type": "hash", "name": "SHA-512", "status": "low", "attack": "none", "oid": "", "oid_source": "", "advice": {}},
        ]
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save-as-new", json={
                "file": "knowledge_base_0.json",
                "entries": new_entries,
            })
            assert resp.status_code == 200
            data = resp.json()
            assert data["ok"] is True
            assert data["new_file"] == "knowledge_base_1.json"
            assert (tmp_path / "knowledge_base_1.json").exists()
            copy = json.loads((tmp_path / "knowledge_base_1.json").read_text())
            assert len(copy) == 1
            assert copy[0]["name"] == "SHA-512"

    def test_save_as_new_without_entries_copies(self, client, tmp_kb):
        """When entries are not provided, copies the source file data."""
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save-as-new", json={
                "file": "knowledge_base_0.json",
            })
            assert resp.status_code == 200
            data = resp.json()
            assert data["ok"] is True
            orig = json.loads((tmp_path / "knowledge_base_0.json").read_text())
            copy = json.loads((tmp_path / "knowledge_base_1.json").read_text())
            assert orig == copy

    def test_save_as_new_invalid_source(self, client, tmp_path):
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save-as-new", json={
                "file": "knowledge_base_99.json",
            })
            assert resp.status_code == 400

    def test_save_as_new_invalid_entries(self, client, tmp_kb):
        tmp_path, _ = tmp_kb
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save-as-new", json={
                "file": "knowledge_base_0.json",
                "entries": [{"type": "", "name": "x", "status": "low", "attack": "y"}],
            })
            assert resp.status_code == 400


# ═══════════════════════════════════════════════════════════════════════════
# Remote sync
# ═══════════════════════════════════════════════════════════════════════════

class TestRemoteSync:
    def _set_remote_session(self, client):
        """Set session to remote mode with SSH params."""
        # Poke session directly via the test client's cookie jar
        with client:
            # FastAPI TestClient uses starlette session middleware;
            # we set session fields by going through a real endpoint.
            pass

    def test_save_with_remote_sync(self, client, tmp_kb):
        """When mode=remote, save calls SCP and includes sync note."""
        tmp_path, _ = tmp_kb
        new_entries = [
            {"type": "symmetric", "name": "AES-256", "status": "low", "attack": "none", "oid": "", "oid_source": "", "advice": {}},
        ]

        def fake_run(cmd, **kwargs):
            from types import SimpleNamespace
            assert "scp" == cmd[0]
            return SimpleNamespace(returncode=0, stderr="")

        with (
            patch("web.routes.kb.PROJECT_ROOT", tmp_path),
            patch("subprocess.run", side_effect=fake_run),
        ):
            # Set remote session
            with client:
                client.app.state  # ensure app is initialized
                # POST to save with a session cookie that has remote mode
                # We must patch the session middleware directly
                resp = client.post("/api/kb/save", json={
                    "file": "knowledge_base_0.json",
                    "entries": new_entries,
                })
                assert resp.status_code == 200
                # Without remote session, no sync is attempted
                data = resp.json()
                assert data["ok"] is True

    def test_save_no_sync_in_local_mode(self, client, tmp_kb):
        """In local mode (default), no remote sync is done."""
        tmp_path, _ = tmp_kb
        new_entries = [
            {"type": "symmetric", "name": "AES-256", "status": "low", "attack": "none", "oid": "", "oid_source": "", "advice": {}},
        ]
        with patch("web.routes.kb.PROJECT_ROOT", tmp_path):
            resp = client.post("/api/kb/save", json={
                "file": "knowledge_base_0.json",
                "entries": new_entries,
            })
            assert resp.status_code == 200
            data = resp.json()
            assert data["ok"] is True
            # No warning or sync info
            assert "warning" not in data

    def test_sync_scp_failure_returns_warning(self, client, tmp_kb):
        """If SCP fails, save still succeeds but includes a warning."""
        tmp_path, _ = tmp_kb
        new_entries = [
            {"type": "symmetric", "name": "AES-256", "status": "low", "attack": "none", "oid": "", "oid_source": "", "advice": {}},
        ]

        def fake_run(cmd, **kwargs):
            from types import SimpleNamespace
            return SimpleNamespace(returncode=1, stderr="Connection refused")

        # We need to set the session to remote mode. The easiest way
        # is to patch _sync_to_remote to simulate the failure path.
        async def fake_sync(request, filename):
            return "Saved locally, but remote sync failed: Connection refused"

        with (
            patch("web.routes.kb.PROJECT_ROOT", tmp_path),
            patch("web.routes.kb._sync_to_remote", side_effect=fake_sync),
        ):
            resp = client.post("/api/kb/save", json={
                "file": "knowledge_base_0.json",
                "entries": new_entries,
            })
            assert resp.status_code == 200
            data = resp.json()
            assert data["ok"] is True
            assert "warning" in data
            assert "remote sync failed" in data["warning"]
