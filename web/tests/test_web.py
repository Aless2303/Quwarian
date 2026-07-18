"""Tests for the Quwarian web interface."""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

# Ensure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from web.app import app


@pytest.fixture
def client():
    """Create a TestClient for the FastAPI app."""
    return TestClient(app)


# ═══════════════════════════════════════════════════════════════════════════
# Landing Page
# ═══════════════════════════════════════════════════════════════════════════

class TestLanding:
    def test_landing_page_loads(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert "QUWARIAN" in resp.text
        assert "Local Machine Scan" in resp.text
        assert "Remote SSH Deployment" in resp.text

    def test_landing_contains_mode_forms(self, client):
        resp = client.get("/")
        assert 'name="mode" value="local"' in resp.text
        assert 'name="mode" value="remote"' in resp.text


# ═══════════════════════════════════════════════════════════════════════════
# Mode Selection
# ═══════════════════════════════════════════════════════════════════════════

class TestModeSelection:
    def test_select_local_mode_redirects_to_ansible(self, client):
        resp = client.post("/setup/mode", data={"mode": "local"}, follow_redirects=False)
        assert resp.status_code == 303
        assert "/setup/ansible" in resp.headers["location"]

    def test_select_remote_mode_redirects_to_ssh(self, client):
        resp = client.post("/setup/mode", data={"mode": "remote"}, follow_redirects=False)
        assert resp.status_code == 303
        assert "/setup/ssh" in resp.headers["location"]


# ═══════════════════════════════════════════════════════════════════════════
# SSH Setup
# ═══════════════════════════════════════════════════════════════════════════

class TestSSHSetup:
    def test_ssh_form_requires_remote_mode(self, client):
        """Without remote mode set, should redirect to landing."""
        resp = client.get("/setup/ssh", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/"

    def test_ssh_form_accessible_in_remote_mode(self, client):
        client.post("/setup/mode", data={"mode": "remote"})
        resp = client.get("/setup/ssh")
        assert resp.status_code == 200
        assert "SSH Connection Setup" in resp.text

    def test_ssh_submit_missing_key_shows_error(self, client):
        client.post("/setup/mode", data={"mode": "remote"})
        resp = client.post("/setup/ssh", data={
            "ssh_host": "10.0.0.1",
            "ssh_user": "ubuntu",
            "ssh_key_path": "/nonexistent/path/key.pem",
            "ssh_port": 22,
            "remote_project_dir": "~/NEW_LICENTA",
        })
        assert resp.status_code == 200
        assert "not found" in resp.text


# ═══════════════════════════════════════════════════════════════════════════
# Ansible Setup
# ═══════════════════════════════════════════════════════════════════════════

class TestAnsibleSetup:
    def test_ansible_page_loads(self, client):
        client.post("/setup/mode", data={"mode": "local"})
        resp = client.get("/setup/ansible")
        assert resp.status_code == 200
        assert "Deployment Mode" in resp.text

    def test_skip_ansible_completes_setup(self, client):
        client.post("/setup/mode", data={"mode": "local"})
        resp = client.post("/setup/ansible", data={"use_ansible": "no"}, follow_redirects=False)
        assert resp.status_code == 303
        assert "/dashboard" in resp.headers["location"]

    def test_use_ansible_redirects_to_inventory(self, client):
        client.post("/setup/mode", data={"mode": "local"})
        resp = client.post("/setup/ansible", data={"use_ansible": "yes"}, follow_redirects=False)
        assert resp.status_code == 303
        assert "/setup/ansible/inventory" in resp.headers["location"]


# ═══════════════════════════════════════════════════════════════════════════
# Dashboard
# ═══════════════════════════════════════════════════════════════════════════

class TestDashboard:
    def test_dashboard_requires_setup(self, client):
        resp = client.get("/dashboard", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/"

    @patch("web.routes.scans._get_db")
    def test_dashboard_after_setup(self, mock_db, client):
        mock_db.return_value = None
        # Complete setup
        client.post("/setup/mode", data={"mode": "local"})
        client.post("/setup/ansible", data={"use_ansible": "no"})
        resp = client.get("/dashboard")
        assert resp.status_code == 200
        assert "Dashboard" in resp.text
        assert "New Scan" in resp.text
        assert "Active Scans" in resp.text
        assert "Previous Scans" in resp.text


# ═══════════════════════════════════════════════════════════════════════════
# Scan Pages
# ═══════════════════════════════════════════════════════════════════════════

class TestScanPages:
    def _setup_session(self, client):
        client.post("/setup/mode", data={"mode": "local"})
        client.post("/setup/ansible", data={"use_ansible": "no"})

    @patch("web.routes.scans._get_db")
    def test_new_scan_page_loads(self, mock_db, client):
        mock_db.return_value = None
        self._setup_session(client)
        resp = client.get("/scans/new")
        assert resp.status_code == 200
        assert "Targets" in resp.text
        assert "Scan Modules" in resp.text
        assert "Launch Scan" in resp.text

    @patch("web.routes.scans._get_db")
    def test_new_scan_requires_targets(self, mock_db, client):
        mock_db.return_value = None
        self._setup_session(client)
        resp = client.post("/scans/new", data={"targets": ""})
        assert resp.status_code == 200
        assert "Please specify" in resp.text

    @patch("web.routes.scans._get_db")
    def test_active_scans_page(self, mock_db, client):
        db_mock = MagicMock()
        db_mock.list_scans.return_value = []
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/active")
        assert resp.status_code == 200
        assert "Active Scans" in resp.text

    @patch("web.routes.scans._get_db")
    def test_previous_scans_page(self, mock_db, client):
        db_mock = MagicMock()
        db_mock.list_scans.return_value = [
            {
                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "created_at": "2026-04-15 10:00:00",
                "target_input": "10.0.10.0/24",
                "status": "completed",
                "tcp_open_count": 42,
                "udp_open_count": 10,
            }
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/previous")
        assert resp.status_code == 200
        assert "10.0.10.0/24" in resp.text
        assert "completed" in resp.text

    @patch("web.routes.scans._get_db")
    def test_previous_scans_search(self, mock_db, client):
        db_mock = MagicMock()
        db_mock.list_scans.return_value = [
            {"id": "11111111-2222-3333-4444-555555555555", "created_at": "2026-04-15", "target_input": "10.0.10.0/24", "status": "completed", "tcp_open_count": 5, "udp_open_count": 2},
            {"id": "66666666-7777-8888-9999-aaaaaaaaaaaa", "created_at": "2026-04-14", "target_input": "10.1.30.0/24", "status": "completed", "tcp_open_count": 3, "udp_open_count": 1},
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/previous?q=10.1.30")
        assert resp.status_code == 200
        assert "10.1.30.0/24" in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_page(self, mock_db, client):
        scan_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        db_mock = MagicMock()
        db_mock.placeholder = "%s"
        db_mock.get_scan_by_id.return_value = {
            "id": scan_id, "target_input": "10.0.10.0/24",
            "created_at": "2026-04-15", "status": "completed",
            "tcp_open_count": 42, "udp_open_count": 10,
        }
        db_mock.list_hosts.return_value = [
            {"id": "h1", "ip_address": "10.0.10.252", "hostname": "buc-router"}
        ]
        # alive-map cursor
        alive_cursor = MagicMock()
        alive_cursor.fetchall.return_value = [("h1", True)]
        # ports cursor (with service JOIN)
        ports_cursor = MagicMock()
        ports_cursor.fetchall.return_value = [
            ("p1", "h1", "10.0.10.252", "tcp", 22, "open", "ssh"),
        ]
        db_mock.conn.cursor.side_effect = [alive_cursor, ports_cursor]
        db_mock.list_crypto_analysis_runs.return_value = []
        mock_db.return_value = db_mock

        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}")
        assert resp.status_code == 200
        assert "10.0.10.252" in resp.text
        assert "buc-router" in resp.text

    def _mock_scan_detail_db(self):
        """Build a mock DB for scan_detail tests."""
        scan_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        db_mock = MagicMock()
        db_mock.placeholder = "%s"
        db_mock.get_scan_by_id.return_value = {
            "id": scan_id, "target_input": "10.0.10.0/24",
            "created_at": "2026-04-15", "status": "completed",
            "tcp_open_count": 42, "udp_open_count": 10,
        }
        db_mock.list_hosts.return_value = [
            {"id": "h1", "ip_address": "10.0.10.1", "hostname": "gw"},
            {"id": "h2", "ip_address": "10.0.10.252", "hostname": "buc-router"},
        ]
        alive_cursor = MagicMock()
        alive_cursor.fetchall.return_value = [("h1", True), ("h2", False)]
        ports_cursor = MagicMock()
        ports_cursor.fetchall.return_value = [
            ("p1", "h1", "10.0.10.1", "tcp", 22, "open", "ssh"),
            ("p2", "h1", "10.0.10.1", "tcp", 80, "open", "http"),
            ("p3", "h2", "10.0.10.252", "udp", 53, "open", ""),
        ]
        db_mock.conn.cursor.side_effect = [alive_cursor, ports_cursor]
        db_mock.list_crypto_analysis_runs.return_value = []
        return scan_id, db_mock

    @patch("web.routes.scans._get_db")
    def test_scan_detail_hosts_alive(self, mock_db, client):
        """Hosts alive icon shows ✔ for alive hosts and ✘ for dead."""
        scan_id, db_mock = self._mock_scan_detail_db()
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}")
        assert resp.status_code == 200
        # h1 is alive, h2 is not — page should show both icons
        assert "✔" in resp.text
        assert "✘" in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_ports_ip_and_service(self, mock_db, client):
        """Ports tab shows real IP addresses and service names (not '?')."""
        scan_id, db_mock = self._mock_scan_detail_db()
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}?tab=ports")
        assert resp.status_code == 200
        assert "10.0.10.1" in resp.text
        assert "10.0.10.252" in resp.text
        assert "ssh" in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_ports_pagination(self, mock_db, client):
        """Pagination controls appear and row numbers are correct."""
        scan_id, db_mock = self._mock_scan_detail_db()
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}?tab=ports&per_page=2&page_ports=1")
        assert resp.status_code == 200
        assert "Page 1" in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_ports_filter(self, mock_db, client):
        """Port filter by protocol narrows results."""
        scan_id, db_mock = self._mock_scan_detail_db()
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}?tab=ports&filter_protocol=udp")
        assert resp.status_code == 200
        # Only the UDP port should show
        assert "10.0.10.252" in resp.text
        # Filtered count text
        assert "of 1" in resp.text

    @patch("web.routes.scans._get_db")
    def test_new_scan_has_name_field(self, mock_db, client):
        """New scan form should include a scan name input."""
        mock_db.return_value = None
        self._setup_session(client)
        resp = client.get("/scans/new")
        assert resp.status_code == 200
        assert 'name="scan_name"' in resp.text
        assert "Scan Name" in resp.text

    @patch("web.routes.scans._get_db")
    def test_previous_scans_shows_scan_name(self, mock_db, client):
        """Previous scans table should show scope_note when available."""
        db_mock = MagicMock()
        db_mock.placeholder = "%s"
        udp_cursor = MagicMock()
        udp_cursor.fetchone.return_value = (5,)
        db_mock.conn.cursor.return_value = udp_cursor
        db_mock.list_scans.return_value = [
            {
                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "created_at": "2026-04-15 10:00:00",
                "target_input": "10.0.10.0/24",
                "scope_note": "Production scan #1",
                "status": "completed",
                "tcp_open_count": 42,
                "udp_open_count": None,
            }
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/previous")
        assert resp.status_code == 200
        assert "Production scan #1" in resp.text

    @patch("web.routes.scans._get_db")
    def test_previous_scans_udp_count_computed(self, mock_db, client):
        """When udp_open_count is NULL in DB, the route computes it from port data."""
        db_mock = MagicMock()
        db_mock.placeholder = "%s"
        udp_cursor = MagicMock()
        udp_cursor.fetchone.return_value = (17,)
        db_mock.conn.cursor.return_value = udp_cursor
        db_mock.list_scans.return_value = [
            {
                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "created_at": "2026-04-15 10:00:00",
                "target_input": "10.0.10.0/24",
                "scope_note": "unified-full-scan",
                "status": "completed",
                "tcp_open_count": 42,
                "udp_open_count": None,
            }
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/previous")
        assert resp.status_code == 200
        assert "17" in resp.text

    @patch("web.routes.scans._get_db")
    def test_previous_scans_search_by_scope_note(self, mock_db, client):
        """Search in previous scans should match scope_note."""
        db_mock = MagicMock()
        db_mock.placeholder = "%s"
        udp_cursor = MagicMock()
        udp_cursor.fetchone.return_value = (0,)
        db_mock.conn.cursor.return_value = udp_cursor
        db_mock.list_scans.return_value = [
            {"id": "11111111-2222-3333-4444-555555555555", "created_at": "2026-04-15",
             "target_input": "10.0.10.0/24", "scope_note": "Lab test run",
             "status": "completed", "tcp_open_count": 5, "udp_open_count": 2},
            {"id": "66666666-7777-8888-9999-aaaaaaaaaaaa", "created_at": "2026-04-14",
             "target_input": "10.1.30.0/24", "scope_note": "Production audit",
             "status": "completed", "tcp_open_count": 3, "udp_open_count": 1},
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/previous?q=lab+test")
        assert resp.status_code == 200
        assert "Lab test run" in resp.text
        # The other scan should be filtered out
        assert "Production audit" not in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_shows_scan_name(self, mock_db, client):
        """Scan detail header should show scope_note as title."""
        scan_id, db_mock = self._mock_scan_detail_db()
        db_mock.get_scan_by_id.return_value["scope_note"] = "My custom scan"
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}")
        assert resp.status_code == 200
        assert "My custom scan" in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_report_filter_dialog(self, mock_db, client):
        """Reports tab should have filter controls (severity, hosts, ports)."""
        scan_id, db_mock = self._mock_scan_detail_db()
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}?tab=reports")
        assert resp.status_code == 200
        assert "Severity Levels" in resp.text
        assert "report-filter-sev" in resp.text
        assert "report-filter-host" in resp.text
        assert "report-filter-ports" in resp.text
        assert "Generate HTML" in resp.text
        assert "Generate PDF" in resp.text

    @patch("web.routes.scans._get_db")
    def test_active_scans_has_stop_button(self, mock_db, client):
        """Active scans list should have a stop button for each scan."""
        db_mock = MagicMock()
        db_mock.list_scans.return_value = [
            {"id": "aaaa-bbbb-running", "target_input": "10.0.0.0/24",
             "scope_note": "test scan", "created_at": "2026-04-16",
             "status": "running", "tcp_open_count": 10, "udp_open_count": 3},
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get("/scans/active")
        assert resp.status_code == 200
        assert "Stop" in resp.text
        assert "/api/scans/" in resp.text
        assert "/stop" in resp.text

    @patch("web.routes.scans._get_db")
    def test_scan_detail_no_search_in_ports(self, mock_db, client):
        """Ports tab should NOT have a search text input."""
        scan_id, db_mock = self._mock_scan_detail_db()
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}?tab=ports")
        assert resp.status_code == 200
        assert 'placeholder="IP, port, service' not in resp.text

    @patch("web.routes.scans._get_db")
    def test_crypto_service_enriched_from_port(self, mock_db, client):
        """Crypto tab should show enriched service names (e.g. SNMP) not 'other'."""
        scan_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        db_mock = MagicMock()
        db_mock.placeholder = "%s"
        db_mock.get_scan_by_id.return_value = {
            "id": scan_id, "target_input": "10.0.0.0/24",
            "created_at": "2026-04-16", "status": "completed",
            "tcp_open_count": 0, "udp_open_count": 1,
        }
        db_mock.list_hosts.return_value = [
            {"id": "h1", "ip_address": "10.0.0.2", "hostname": None},
        ]
        alive_cursor = MagicMock()
        alive_cursor.fetchall.return_value = [("h1", True)]
        ports_cursor = MagicMock()
        ports_cursor.fetchall.return_value = []
        # Crypto port resolution cursor: port_id → (port_num, protocol)
        crypto_port_cursor = MagicMock()
        crypto_port_cursor.fetchall.return_value = [("p1", 161, "udp")]
        db_mock.conn.cursor.side_effect = [alive_cursor, ports_cursor, crypto_port_cursor]
        db_mock.list_crypto_analysis_runs.return_value = [{"id": "run1"}]
        db_mock.list_crypto_findings.return_value = [
            {
                "id": "f1", "run_id": "run1", "host_id": "h1",
                "ip_address": "10.0.0.2", "port_id": "p1",
                "service_type": "other", "canonical_name": "no_encryption",
                "kb_type": None, "kb_status": "critical",
                "kb_attack": None, "in_kb": True,
            },
        ]
        mock_db.return_value = db_mock
        self._setup_session(client)
        resp = client.get(f"/scans/{scan_id}?tab=crypto")
        assert resp.status_code == 200
        # Should show enriched "SNMP" instead of raw "other"
        assert "SNMP" in resp.text


# ═══════════════════════════════════════════════════════════════════════════
# API Endpoints
# ═══════════════════════════════════════════════════════════════════════════

class TestAPI:
    @patch("web.routes.api._get_db")
    def test_health_check(self, mock_db, client):
        mock_db.return_value = None
        resp = client.get("/api/health")
        assert resp.status_code == 200
        assert "PostgreSQL" in resp.text

    def test_ssh_test_missing_config(self, client):
        resp = client.post("/api/ssh/test")
        assert resp.status_code == 200
        assert "Missing" in resp.text

    @patch("web.routes.api._get_db")
    def test_stop_scan_running(self, mock_db, client):
        """Stop a running scan → success message."""
        db_mock = MagicMock()
        db_mock.get_scan_by_id.return_value = {"id": "s1", "status": "running"}
        mock_db.return_value = db_mock
        resp = client.post("/api/scans/s1/stop")
        assert resp.status_code == 200
        assert "Stop requested" in resp.text
        db_mock.update_scan_stats.assert_called_once_with("s1", status="stopped")

    @patch("web.routes.api._get_db")
    def test_stop_scan_already_completed(self, mock_db, client):
        """Stopping a completed scan → warning message."""
        db_mock = MagicMock()
        db_mock.get_scan_by_id.return_value = {"id": "s1", "status": "completed"}
        mock_db.return_value = db_mock
        resp = client.post("/api/scans/s1/stop")
        assert resp.status_code == 200
        assert "already" in resp.text
        db_mock.update_scan_stats.assert_not_called()

    @patch("web.routes.api._get_db")
    def test_stop_scan_not_found(self, mock_db, client):
        """Stopping a non-existent scan → error."""
        db_mock = MagicMock()
        db_mock.get_scan_by_id.return_value = None
        mock_db.return_value = db_mock
        resp = client.post("/api/scans/s1/stop")
        assert resp.status_code == 200
        assert "not found" in resp.text

    @patch("web.routes.api.subprocess")
    def test_launch_scan_remote_quotes_scope_note(self, mock_subprocess, client):
        """scope_note with spaces must be shlex-quoted in remote SSH command."""
        import json
        # Setup remote session
        client.post("/setup/mode", data={"mode": "remote"}, follow_redirects=False)
        client.post("/setup/ssh", data={
            "ssh_host": "10.0.0.1", "ssh_user": "ubuntu",
            "ssh_key_path": "/tmp/key.pem", "ssh_port": "22",
            "remote_project_dir": "~/PROJECT",
        }, follow_redirects=False)
        client.post("/setup/ansible", data={"action": "skip"}, follow_redirects=False)

        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ""
        mock_result.stderr = ""
        mock_subprocess.run.return_value = mock_result
        mock_subprocess.TimeoutExpired = TimeoutError

        resp = client.post("/api/scans/launch", data={
            "targets": "10.0.0.0/24",
            "modules": json.dumps(["tcp"]),
            "params": json.dumps({"scope_note": "My scan with spaces"}),
        })
        assert resp.status_code == 200
        # Verify shlex.quote() was applied — the SSH command should contain
        # the scope_note value as a single quoted shell token
        call_args = mock_subprocess.run.call_args
        ssh_cmd_list = call_args[0][0]
        remote_cmd_str = ssh_cmd_list[-1]  # last element = the remote command
        assert "'My scan with spaces'" in remote_cmd_str


class TestLaunchInspection:
    """Credentialed host-inspection launch endpoint (/api/inspect/launch)."""

    def test_requires_scan_id_and_ip(self, client):
        resp = client.post("/api/inspect/launch", data={"ip": "", "scan_id": ""})
        assert resp.status_code == 200
        assert "required" in resp.text

    def test_requires_credentials(self, client):
        resp = client.post("/api/inspect/launch", data={
            "scan_id": "s1", "ip": "10.0.10.5",
        })
        assert resp.status_code == 200
        assert "private key" in resp.text.lower()

    @patch("web.routes.api.subprocess")
    def test_local_launch_runs_script(self, mock_subprocess, client):
        client.post("/setup/mode", data={"mode": "local"}, follow_redirects=False)
        resp = client.post("/api/inspect/launch", data={
            "scan_id": "s1", "ip": "10.0.10.5",
            "username": "ubuntu", "key_path": "/tmp/key.pem", "port": "22",
        })
        assert resp.status_code == 200
        assert "Inspection started" in resp.text
        # The background script must have been spawned via Popen.
        assert mock_subprocess.Popen.called
        popen_cmd = mock_subprocess.Popen.call_args[0][0]
        assert any("run_host_inspection.py" in str(p) for p in popen_cmd)
        assert "10.0.10.5" in popen_cmd

    @patch("web.routes.api.subprocess")
    def test_local_launch_with_pasted_key(self, mock_subprocess, client):
        client.post("/setup/mode", data={"mode": "local"}, follow_redirects=False)
        pem = "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----"
        resp = client.post("/api/inspect/launch", data={
            "scan_id": "s1", "ip": "10.0.10.5", "username": "ubuntu",
            "key_data": pem, "port": "22",
        })
        assert resp.status_code == 200
        assert "Inspection started" in resp.text
        popen_cmd = mock_subprocess.Popen.call_args[0][0]
        assert "--key-data" in popen_cmd
        assert pem in popen_cmd


class TestNewScanInspectionFlow:
    """Flow 2: upfront credentialed inspection fields flow into scan params."""

    def _complete_setup(self, client):
        client.post("/setup/mode", data={"mode": "local"}, follow_redirects=False)
        client.post("/setup/ansible", data={"action": "skip"}, follow_redirects=False)

    def test_multi_host_targets_carried_into_launch(self, client):
        self._complete_setup(client)
        import json as _json
        targets = [
            {"ip": "10.0.10.5", "username": "ubuntu", "port": "22", "key_path": "/k1.pem"},
            {"ip": "10.1.30.21", "username": "root", "port": "2222", "password": "secret"},
        ]
        resp = client.post("/scans/new", data={
            "targets": "10.0.10.0/24",
            "mod_tcp": "on",
            "inspect_targets_json": _json.dumps(targets),
        })
        assert resp.status_code == 200
        # Both hosts, each with its own credentials, embedded for launch.
        assert "inspect_targets_json" in resp.text
        assert "10.0.10.5" in resp.text
        assert "10.1.30.21" in resp.text

    def test_target_without_credentials_dropped(self, client):
        self._complete_setup(client)
        import json as _json
        targets = [{"ip": "10.0.10.5"}]  # no key/password
        resp = client.post("/scans/new", data={
            "targets": "10.0.10.0/24", "mod_tcp": "on",
            "inspect_targets_json": _json.dumps(targets),
        })
        assert resp.status_code == 200
        assert "inspect_targets_json" not in resp.text

    def test_no_inspection_when_blank(self, client):
        self._complete_setup(client)
        resp = client.post("/scans/new", data={
            "targets": "10.0.10.0/24", "mod_tcp": "on", "inspect_targets_json": "",
        })
        assert resp.status_code == 200
        assert "inspect_targets_json" not in resp.text


class TestManualFinding:
    """Analyst-entered manual finding endpoints."""

    def test_add_requires_algorithm(self, client):
        resp = client.post("/api/findings/manual", data={"scan_id": "s1", "canonical_name": ""})
        assert resp.status_code == 200
        assert "required" in resp.text

    @patch("web.routes.api._get_db")
    def test_add_minimal_inserts(self, mock_db, client):
        db = MagicMock()
        mock_db.return_value = db
        resp = client.post("/api/findings/manual", data={
            "scan_id": "s1", "canonical_name": "SHA-1",
            "ip_address": "10.1.30.162", "port": "26257", "service_type": "CockroachDB",
        })
        assert resp.status_code == 200
        assert "added" in resp.text.lower()
        db.insert_manual_finding.assert_called_once()
        kwargs = db.insert_manual_finding.call_args.kwargs
        assert kwargs["canonical_name"] == "SHA-1"
        assert kwargs["port"] == 26257
        assert kwargs["recommendation"] is None  # blank → None (auto-enrich)

    @patch("web.routes.api._get_db")
    def test_add_full_cpt(self, mock_db, client):
        db = MagicMock()
        mock_db.return_value = db
        resp = client.post("/api/findings/manual", data={
            "scan_id": "s1", "canonical_name": "CustomX", "severity": "high",
            "recommendation": "Migrate to ML-KEM-768.",
        })
        assert resp.status_code == 200
        kwargs = db.insert_manual_finding.call_args.kwargs
        assert kwargs["severity"] == "high"
        assert kwargs["recommendation"] == "Migrate to ML-KEM-768."

    @patch("web.routes.api._get_db")
    def test_delete(self, mock_db, client):
        db = MagicMock()
        mock_db.return_value = db
        resp = client.post("/api/findings/manual/abc-123/delete")
        assert resp.status_code == 200
        db.delete_manual_finding.assert_called_once_with("abc-123")


# ═══════════════════════════════════════════════════════════════════════════
# Setup Reset
# ═══════════════════════════════════════════════════════════════════════════

class TestSetupReset:
    def test_reset_clears_session(self, client):
        # Setup first
        client.post("/setup/mode", data={"mode": "local"})
        client.post("/setup/ansible", data={"use_ansible": "no"})

        # Reset
        resp = client.post("/setup/reset", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/"

        # Dashboard should redirect back to landing
        resp2 = client.get("/dashboard", follow_redirects=False)
        assert resp2.status_code == 303
        assert resp2.headers["location"] == "/"


# ═══════════════════════════════════════════════════════════════════════════
# Static Files
# ═══════════════════════════════════════════════════════════════════════════

class TestStaticFiles:
    def test_logo_accessible(self, client):
        resp = client.get("/static/quwarian.png")
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("image/")
