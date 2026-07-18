"""Tests for VPN detection after removing false-positive injection.

VPN detection now relies only on:
  a) Real probe responses (IKE handshake, OpenVPN control)
  b) Nmap service detection (nmap_service_detection)
  c) Nmap open/open|filtered UDP port (nmap_udp_port_open)

These tests verify:
  - _IANA_VPN_UDP dict is correct
  - The removed function is no longer importable
  - Host discovery probes extra ports (routers/switches)
  - The VPN analyzer groups findings per (host, port)
"""

import ipaddress
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_full_scan import (
    _IANA_VPN_UDP,
    _is_host_alive,
    discover_alive_hosts,
)


class TestIanaVpnUdpDict(unittest.TestCase):
    """Verify _IANA_VPN_UDP contains exactly the expected ports."""

    def test_dict_contents(self):
        self.assertEqual(_IANA_VPN_UDP, {51820: "wireguard", 1194: "openvpn"})

    def test_wireguard_port(self):
        self.assertEqual(_IANA_VPN_UDP[51820], "wireguard")

    def test_openvpn_port(self):
        self.assertEqual(_IANA_VPN_UDP[1194], "openvpn")


class TestAlwaysProbeRemoved(unittest.TestCase):
    """Confirm that _vpn_iana_always_probe has been removed."""

    def test_function_not_importable(self):
        """_vpn_iana_always_probe must NOT exist in run_full_scan."""
        import scripts.run_full_scan as mod
        self.assertFalse(
            hasattr(mod, "_vpn_iana_always_probe"),
            "_vpn_iana_always_probe should have been removed to prevent "
            "false-positive VPN findings on non-VPN hosts",
        )


class TestHostDiscovery(unittest.TestCase):
    """Tests for host discovery functions."""

    def test_localhost_is_alive(self):
        """127.0.0.1 should always respond to ping."""
        self.assertTrue(_is_host_alive("127.0.0.1", timeout=2.0))

    def test_unreachable_ip_returns_false(self):
        """A non-routable IP should fail quickly and return False."""
        self.assertFalse(_is_host_alive("192.0.2.1", timeout=1.0))

    def test_function_signature(self):
        """_is_host_alive accepts ip and timeout parameters."""
        import inspect
        sig = inspect.signature(_is_host_alive)
        self.assertIn("ip", sig.parameters)

    def test_discover_alive_hosts_returns_set(self):
        """discover_alive_hosts returns a set of alive IP strings."""
        result = discover_alive_hosts(["127.0.0.1"], timeout=2.0)
        self.assertIsInstance(result, set)
        self.assertIn("127.0.0.1", result)

    def test_discover_alive_hosts_empty_list(self):
        """Empty IP list returns empty set."""
        result = discover_alive_hosts([], timeout=1.0)
        self.assertIsInstance(result, set)
        self.assertEqual(len(result), 0)

    def test_discover_alive_hosts_unreachable(self):
        """Non-routable IPs should not appear in result."""
        result = discover_alive_hosts(["192.0.2.1"], timeout=1.0)
        self.assertNotIn("192.0.2.1", result)


class TestVpnAnalyzerPerPort(unittest.TestCase):
    """Tests that VPN analyzer groups findings per (host, port).

    This prevents the bug where OpenVPN (1194/udp) algorithms were
    incorrectly attributed to WireGuard (51820/udp) port.
    """

    def setUp(self):
        """Set up a CryptoAnalyzer with the real KB."""
        from unittest.mock import MagicMock
        from crypto_analysis.analyzer import CryptoAnalyzer
        from crypto_analysis.kb_lookup import KnowledgeBase

        kb_path = PROJECT_ROOT / "knowledge_base_0.json"
        self.kb = KnowledgeBase.from_file(str(kb_path))
        mock_db = MagicMock()
        self.analyzer = CryptoAnalyzer(db=mock_db, kb=self.kb)

    def test_wireguard_and_openvpn_on_separate_ports(self):
        """WireGuard algos go to port_wg, OpenVPN to port_ovpn."""
        vpn_results = [
            {
                "host_id": "h1",
                "port_id": "port_wg",
                "service": "wireguard",
                "success": True,
                "metadata": {},
            },
            {
                "host_id": "h1",
                "port_id": "port_ovpn",
                "service": "openvpn",
                "success": True,
                "metadata": {},
            },
        ]
        host_map = {"h1": "10.0.10.19"}

        findings = self.analyzer._analyze_vpn(vpn_results, host_map)

        wg_findings = [f for f in findings if f.canonical_name == "WireGuard"]
        self.assertTrue(len(wg_findings) >= 1, "Should have WireGuard finding")
        for f in wg_findings:
            self.assertEqual(f.port_id, "port_wg",
                             "WireGuard should be on port_wg, not port_ovpn")

        ovpn_findings = [f for f in findings if f.canonical_name == "OpenVPN"]
        self.assertTrue(len(ovpn_findings) >= 1, "Should have OpenVPN finding")
        for f in ovpn_findings:
            self.assertEqual(f.port_id, "port_ovpn",
                             "OpenVPN should be on port_ovpn, not port_wg")

    def test_wireguard_crypto_primitives_on_correct_port(self):
        """ChaCha20-Poly1305, X25519, BLAKE2s should be on WireGuard port."""
        vpn_results = [
            {
                "host_id": "h1",
                "port_id": "port_wg",
                "service": "wireguard",
                "success": True,
                "metadata": {},
            },
            {
                "host_id": "h1",
                "port_id": "port_ovpn",
                "service": "openvpn",
                "success": True,
                "metadata": {},
            },
        ]
        host_map = {"h1": "10.0.10.19"}

        findings = self.analyzer._analyze_vpn(vpn_results, host_map)

        wg_primitives = {"ChaCha20-Poly1305", "X25519", "BLAKE2s"}
        for f in findings:
            if f.canonical_name in wg_primitives:
                self.assertEqual(
                    f.port_id, "port_wg",
                    f"{f.canonical_name} must be on WireGuard port, "
                    f"got port_id={f.port_id}",
                )

    def test_failed_probes_skipped(self):
        """Failed VPN probes should NOT produce findings."""
        vpn_results = [
            {
                "host_id": "h1",
                "port_id": "port_wg",
                "service": "wireguard",
                "success": False,
                "metadata": {},
                "error": "no_response",
            },
        ]
        host_map = {"h1": "10.0.10.19"}

        findings = self.analyzer._analyze_vpn(vpn_results, host_map)
        self.assertEqual(len(findings), 0, "Failed probes should produce no findings")

    def test_ike_on_separate_ports(self):
        """IKE on port 500 and IKE-NATT on port 4500 get separate findings."""
        vpn_results = [
            {
                "host_id": "h1",
                "port_id": "port_500",
                "service": "ike",
                "success": True,
                "metadata": {
                    "ike_version": "2.0",
                    "proposals": "AES-256-CBC;SHA-256;DH-2048",
                },
            },
            {
                "host_id": "h1",
                "port_id": "port_4500",
                "service": "ike-natt",
                "success": True,
                "metadata": {
                    "ike_version": "2.0",
                    "proposals": "AES-256-CBC;SHA-256;DH-2048",
                },
            },
        ]
        host_map = {"h1": "10.0.10.252"}

        findings = self.analyzer._analyze_vpn(vpn_results, host_map)

        port_500 = [f for f in findings if f.port_id == "port_500"]
        port_4500 = [f for f in findings if f.port_id == "port_4500"]

        self.assertTrue(len(port_500) > 0, "Should have findings on port 500")
        self.assertTrue(len(port_4500) > 0, "Should have findings on port 4500")

    def test_single_vpn_service_no_mixing(self):
        """With only WireGuard, no OpenVPN algo should appear."""
        vpn_results = [
            {
                "host_id": "h1",
                "port_id": "port_wg",
                "service": "wireguard",
                "success": True,
                "metadata": {},
            },
        ]
        host_map = {"h1": "10.0.10.19"}

        findings = self.analyzer._analyze_vpn(vpn_results, host_map)

        names = {f.canonical_name for f in findings}
        self.assertIn("WireGuard", names)
        self.assertNotIn("OpenVPN", names,
                         "OpenVPN should NOT appear when only WireGuard is detected")

    def test_openvpn_only_no_wireguard(self):
        """With only OpenVPN, no WireGuard algo should appear."""
        vpn_results = [
            {
                "host_id": "h1",
                "port_id": "port_ovpn",
                "service": "openvpn",
                "success": True,
                "metadata": {},
            },
        ]
        host_map = {"h1": "10.0.10.19"}

        findings = self.analyzer._analyze_vpn(vpn_results, host_map)

        names = {f.canonical_name for f in findings}
        self.assertIn("OpenVPN", names)
        self.assertNotIn("WireGuard", names)
        self.assertNotIn("ChaCha20-Poly1305", names)
        self.assertNotIn("X25519", names)
        self.assertNotIn("BLAKE2s", names)

    def test_empty_vpn_results(self):
        """Empty VPN results produce no findings."""
        findings = self.analyzer._analyze_vpn([], {})
        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
