"""Tests for nmap-based service routing in run_full_scan.py."""

import ipaddress
import sys
import unittest
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from unittest.mock import MagicMock

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_full_scan import _build_service_ports_from_nmap
from discovery_module.nmap_scanner import NmapScanReport
from discovery_module.target_parser import Target


def _make_nmap_report(service_map: dict) -> NmapScanReport:
    """Build a minimal NmapScanReport with the given service_map."""
    target = Target(
        value=ipaddress.IPv4Address("10.0.0.1"),
        kind="ip",
        source="10.0.0.1",
    )
    report = NmapScanReport(target=target)
    report.nmap_available = True
    report.service_map = service_map
    return report


class TestBuildServicePortsFromNmap(unittest.TestCase):
    """Tests for _build_service_ports_from_nmap()."""

    def test_postgresql_on_nonstandard_port(self):
        """PostgreSQL on port 15432 should be routed to db_crypto."""
        nmap_report = _make_nmap_report({
            ("tcp", 15432): {"service_name": "postgresql", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [15432])
        self.assertIn(15432, result["db_crypto"])
        self.assertEqual(result["db_crypto"][15432], "postgresql")

    def test_mysql_on_nonstandard_port(self):
        """MySQL on port 33060 should be routed to db_crypto."""
        nmap_report = _make_nmap_report({
            ("tcp", 33060): {"service_name": "mysql", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [33060])
        self.assertIn(33060, result["db_crypto"])

    def test_smtp_on_nonstandard_port(self):
        """SMTP on port 2525 should be routed to starttls."""
        nmap_report = _make_nmap_report({
            ("tcp", 2525): {"service_name": "smtp", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [2525])
        self.assertIn(2525, result["starttls"])
        self.assertEqual(result["starttls"][2525], "smtp")

    def test_smtp_with_ssl_not_routed_to_starttls(self):
        """SMTP with tunnel=ssl should NOT be routed to starttls."""
        nmap_report = _make_nmap_report({
            ("tcp", 465): {"service_name": "smtp", "tunnel": "ssl"},
        })
        result = _build_service_ports_from_nmap(nmap_report, [465])
        self.assertNotIn(465, result["starttls"])

    def test_http_plaintext_detection(self):
        """HTTP without ssl tunnel should be routed to plaintext_http."""
        nmap_report = _make_nmap_report({
            ("tcp", 8080): {"service_name": "http", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [8080])
        self.assertIn(8080, result["plaintext_http"])
        self.assertEqual(result["plaintext_http"][8080], "http")

    def test_https_not_plaintext(self):
        """HTTP with tunnel=ssl should NOT be flagged as plaintext."""
        nmap_report = _make_nmap_report({
            ("tcp", 443): {"service_name": "http", "tunnel": "ssl"},
        })
        result = _build_service_ports_from_nmap(nmap_report, [443])
        self.assertNotIn(443, result["plaintext_http"])

    def test_http_proxy_plaintext(self):
        """http-proxy without ssl should be flagged as plaintext HTTP."""
        nmap_report = _make_nmap_report({
            ("tcp", 3128): {"service_name": "http-proxy", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [3128])
        self.assertIn(3128, result["plaintext_http"])

    def test_rdp_on_nonstandard_port(self):
        """RDP on non-standard port should be routed to other_tcp."""
        nmap_report = _make_nmap_report({
            ("tcp", 13389): {"service_name": "ms-wbt-server", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [13389])
        self.assertIn(13389, result["other_tcp"])
        self.assertEqual(result["other_tcp"][13389], "rdp")

    def test_udp_ports_ignored(self):
        """UDP ports should not be processed (nmap routing is TCP only)."""
        nmap_report = _make_nmap_report({
            ("udp", 53): {"service_name": "domain", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [53])
        self.assertEqual(result["other_tcp"], {})

    def test_port_not_in_open_ports(self):
        """Ports not in open_ports should be ignored."""
        nmap_report = _make_nmap_report({
            ("tcp", 15432): {"service_name": "postgresql", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [])  # empty open_ports
        self.assertEqual(result["db_crypto"], {})

    def test_none_nmap_report(self):
        """None nmap_report should return empty dicts."""
        result = _build_service_ports_from_nmap(None, [80, 443])
        for key in ("db_crypto", "starttls", "mqtt", "other_tcp", "plaintext_http"):
            self.assertEqual(result[key], {})

    def test_nmap_not_available(self):
        """nmap_available=False should return empty dicts."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")
        report = NmapScanReport(target=target)
        report.nmap_available = False
        result = _build_service_ports_from_nmap(report, [80])
        for key in ("db_crypto", "starttls", "mqtt", "other_tcp", "plaintext_http"):
            self.assertEqual(result[key], {})

    def test_multiple_services(self):
        """Mixed services on multiple ports route correctly."""
        nmap_report = _make_nmap_report({
            ("tcp", 15432): {"service_name": "postgresql", "tunnel": ""},
            ("tcp", 2525): {"service_name": "smtp", "tunnel": ""},
            ("tcp", 8080): {"service_name": "http", "tunnel": ""},
            ("tcp", 443): {"service_name": "http", "tunnel": "ssl"},
            ("tcp", 13389): {"service_name": "ms-wbt-server", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(
            nmap_report, [15432, 2525, 8080, 443, 13389]
        )
        self.assertIn(15432, result["db_crypto"])
        self.assertIn(2525, result["starttls"])
        self.assertIn(8080, result["plaintext_http"])
        self.assertNotIn(443, result["plaintext_http"])
        self.assertIn(13389, result["other_tcp"])

    def test_empty_service_name_ignored(self):
        """Entries with empty service_name should be skipped."""
        nmap_report = _make_nmap_report({
            ("tcp", 9999): {"service_name": "", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [9999])
        for key in ("db_crypto", "starttls", "mqtt", "other_tcp", "plaintext_http"):
            self.assertNotIn(9999, result[key])

    # ── VPN UDP routing (Fix #1/#2) ───────────────────────────────────────

    def test_openvpn_udp_routed(self):
        """OpenVPN on 1194/udp should appear in vpn_udp."""
        nmap_report = _make_nmap_report({
            ("udp", 1194): {"service_name": "openvpn", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [])
        self.assertIn(1194, result["vpn_udp"])
        self.assertEqual(result["vpn_udp"][1194], "openvpn")

    def test_wireguard_udp_routed(self):
        """WireGuard on 51820/udp should appear in vpn_udp."""
        nmap_report = _make_nmap_report({
            ("udp", 51820): {"service_name": "wireguard", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [])
        self.assertIn(51820, result["vpn_udp"])
        self.assertEqual(result["vpn_udp"][51820], "wireguard")

    def test_isakmp_udp_routed(self):
        """ISAKMP on 500/udp should appear in vpn_udp as ike."""
        nmap_report = _make_nmap_report({
            ("udp", 500): {"service_name": "isakmp", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [])
        self.assertIn(500, result["vpn_udp"])
        self.assertEqual(result["vpn_udp"][500], "ike")

    def test_udp_non_vpn_not_in_vpn_udp(self):
        """Non-VPN UDP services should NOT appear in vpn_udp."""
        nmap_report = _make_nmap_report({
            ("udp", 53): {"service_name": "domain", "tunnel": ""},
        })
        result = _build_service_ports_from_nmap(nmap_report, [])
        self.assertNotIn(53, result["vpn_udp"])


if __name__ == "__main__":
    unittest.main()
