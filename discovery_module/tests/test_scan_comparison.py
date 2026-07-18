"""Tests for discovery_module.scan_comparison — connect vs nmap comparison."""

import ipaddress
import unittest

from discovery_module.nmap_scanner import NmapOsMatch, NmapPortResult, NmapScanReport
from discovery_module.port_scanner import TcpScanReport
from discovery_module.scan_comparison import (
    PortDiscrepancy,
    ScanComparisonReport,
    compare_scans,
    format_comparison_text,
)
from discovery_module.target_parser import Target

_TARGET = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")


def _connect_report(
    open_ports=None,
    closed_ports=None,
    phantom=False,
    phantom_details=None,
) -> TcpScanReport:
    """Helper to build a TcpScanReport for testing."""
    open_ports = open_ports or []
    closed_ports = closed_ports or []
    return TcpScanReport(
        target=_TARGET,
        scanned_ports=sorted(set(open_ports + closed_ports)),
        phantom_probe_ports=[],
        open_ports=sorted(open_ports),
        closed_ports=sorted(closed_ports),
        phantom_detected=phantom,
        phantom_details=phantom_details,
    )


def _nmap_report(
    tcp_open=None,
    tcp_closed=None,
    tcp_filtered=None,
    udp_open=None,
    udp_open_filtered=None,
    os_guess=None,
    os_matches=None,
    available=True,
    duration_ms=5000.0,
    service_map=None,
) -> NmapScanReport:
    """Helper to build an NmapScanReport for testing."""
    tcp_open = tcp_open or []
    tcp_closed = tcp_closed or []
    tcp_filtered = tcp_filtered or []
    udp_open = udp_open or []
    udp_open_filtered = udp_open_filtered or []

    ports = []
    for p in tcp_open:
        ports.append(NmapPortResult(port=p, protocol="tcp", state="open"))
    for p in tcp_closed:
        ports.append(NmapPortResult(port=p, protocol="tcp", state="closed"))
    for p in tcp_filtered:
        ports.append(NmapPortResult(port=p, protocol="tcp", state="filtered"))
    for p in udp_open:
        ports.append(NmapPortResult(port=p, protocol="udp", state="open"))
    for p in udp_open_filtered:
        ports.append(NmapPortResult(port=p, protocol="udp", state="open|filtered"))

    return NmapScanReport(
        target=_TARGET,
        ports=ports,
        tcp_open=sorted(tcp_open),
        tcp_closed=sorted(tcp_closed),
        tcp_filtered=sorted(tcp_filtered),
        udp_open=sorted(udp_open),
        udp_open_filtered=sorted(udp_open_filtered),
        os_matches=os_matches or [],
        os_guess=os_guess,
        nmap_available=available,
        scan_duration_ms=duration_ms,
        service_map=service_map or {},
    )


# ===========================================================================
# Test cases
# ===========================================================================


class TestCompareScansIdentical(unittest.TestCase):
    """Both engines find exactly the same open ports."""

    def test_perfect_agreement(self):
        connect = _connect_report(open_ports=[22, 80, 443])
        nmap = _nmap_report(tcp_open=[22, 80, 443])

        r = compare_scans(connect, nmap, connect_duration_ms=1000.0)

        self.assertEqual(r.tcp_both_open, [22, 80, 443])
        self.assertEqual(r.tcp_only_connect, [])
        self.assertEqual(r.tcp_only_nmap, [])
        self.assertEqual(r.merged_tcp_open, [22, 80, 443])
        self.assertAlmostEqual(r.concordance_pct, 100.0, places=1)

    def test_both_find_nothing(self):
        connect = _connect_report(open_ports=[])
        nmap = _nmap_report(tcp_open=[])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_both_open, [])
        self.assertEqual(r.merged_tcp_open, [])
        self.assertAlmostEqual(r.concordance_pct, 100.0, places=1)


class TestCompareScansDisjoint(unittest.TestCase):
    """Each engine finds ports the other doesn't."""

    def test_completely_disjoint(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[443, 8080])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_both_open, [])
        self.assertEqual(r.tcp_only_connect, [22, 80])
        self.assertEqual(r.tcp_only_nmap, [443, 8080])
        self.assertEqual(r.merged_tcp_open, [22, 80, 443, 8080])
        self.assertAlmostEqual(r.concordance_pct, 0.0, places=1)

    def test_one_common_one_each(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[22, 443])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_both_open, [22])
        self.assertEqual(r.tcp_only_connect, [80])
        self.assertEqual(r.tcp_only_nmap, [443])
        self.assertEqual(r.merged_tcp_open, [22, 80, 443])
        # 1 agreed / 3 total = 33.3%
        self.assertAlmostEqual(r.concordance_pct, 33.3, places=1)


class TestCompareScansOneSided(unittest.TestCase):
    """Only one engine found open ports."""

    def test_only_connect_finds_ports(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_only_connect, [22, 80])
        self.assertEqual(r.tcp_only_nmap, [])
        self.assertEqual(r.merged_tcp_open, [22, 80])
        self.assertAlmostEqual(r.concordance_pct, 0.0, places=1)

    def test_only_nmap_finds_ports(self):
        connect = _connect_report(open_ports=[])
        nmap = _nmap_report(tcp_open=[22, 80, 443])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_only_connect, [])
        self.assertEqual(r.tcp_only_nmap, [22, 80, 443])
        self.assertEqual(r.merged_tcp_open, [22, 80, 443])


class TestCompareScansFiltered(unittest.TestCase):
    """Nmap reports filtered ports."""

    def test_filtered_not_in_merged(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(tcp_open=[22], tcp_filtered=[80, 443])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_filtered, [80, 443])
        # Filtered ports should NOT appear in only_connect
        self.assertEqual(r.tcp_only_connect, [])
        # Merged = union of open only
        self.assertEqual(r.merged_tcp_open, [22])

    def test_connect_open_nmap_filtered(self):
        """Connect says open, nmap says filtered → state diff."""
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[22], tcp_filtered=[80])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.tcp_both_open, [22])
        # Port 80 is open in connect but filtered in nmap
        # It should NOT be in tcp_only_connect (which excludes filtered)
        self.assertEqual(r.tcp_only_connect, [])
        # But it SHOULD appear in state_diffs
        self.assertTrue(any(d.port == 80 for d in r.tcp_state_diffs))
        # Merged still includes 80 because connect saw it as open
        self.assertEqual(r.merged_tcp_open, [22, 80])


class TestCompareScansUdp(unittest.TestCase):
    """UDP data from nmap is passed through."""

    def test_udp_data(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(tcp_open=[22], udp_open=[53, 123],
                            udp_open_filtered=[161])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.udp_open, [53, 123])
        self.assertEqual(r.udp_open_filtered, [161])


class TestCompareScansOsGuess(unittest.TestCase):
    """OS guess from nmap is passed through."""

    def test_os_guess(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(tcp_open=[22], os_guess="Linux 5.4 - 5.10")

        r = compare_scans(connect, nmap)

        self.assertEqual(r.os_guess, "Linux 5.4 - 5.10")


class TestCompareScansServiceMap(unittest.TestCase):
    """Service map from nmap is passed through."""

    def test_service_map(self):
        svc_map = {("tcp", 22): {"service_name": "ssh", "product": "OpenSSH"}}
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(tcp_open=[22], service_map=svc_map)

        r = compare_scans(connect, nmap)

        self.assertIn(("tcp", 22), r.service_map)
        self.assertEqual(r.service_map[("tcp", 22)]["service_name"], "ssh")


class TestCompareScansPhantom(unittest.TestCase):
    """Phantom detection flag is carried through."""

    def test_phantom_flag(self):
        connect = _connect_report(open_ports=[22], phantom=True,
                                  phantom_details="lots of open ports")
        nmap = _nmap_report(tcp_open=[22])

        r = compare_scans(connect, nmap)

        self.assertTrue(r.connect_phantom)


class TestCompareScansTiming(unittest.TestCase):
    """Timing values are recorded."""

    def test_timing(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(tcp_open=[22], duration_ms=7500.0)

        r = compare_scans(connect, nmap, connect_duration_ms=3000.0)

        self.assertAlmostEqual(r.connect_duration_ms, 3000.0, places=1)
        self.assertAlmostEqual(r.nmap_duration_ms, 7500.0, places=1)


class TestCompareScansNmapUnavailable(unittest.TestCase):
    """When nmap is not available."""

    def test_nmap_unavailable_flag(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(available=False)

        r = compare_scans(connect, nmap)

        self.assertFalse(r.nmap_available)


class TestCompareScansStateDiffs(unittest.TestCase):
    """State differences between engines."""

    def test_connect_open_nmap_closed(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[22], tcp_closed=[80])

        r = compare_scans(connect, nmap)

        diffs_80 = [d for d in r.tcp_state_diffs if d.port == 80]
        self.assertEqual(len(diffs_80), 1)
        self.assertEqual(diffs_80[0].connect_state, "open")
        self.assertEqual(diffs_80[0].nmap_state, "closed")


class TestCompareScansMergedSorted(unittest.TestCase):
    """Merged open ports should always be sorted."""

    def test_merged_sorted(self):
        connect = _connect_report(open_ports=[443, 22])
        nmap = _nmap_report(tcp_open=[80, 8080])

        r = compare_scans(connect, nmap)

        self.assertEqual(r.merged_tcp_open, [22, 80, 443, 8080])


class TestCompareScansConcordanceEdge(unittest.TestCase):
    """Edge cases for concordance calculation."""

    def test_half_agreement(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[22, 443])

        r = compare_scans(connect, nmap)

        # 1 agreed / 3 total unique open = 33.3%
        self.assertAlmostEqual(r.concordance_pct, 33.3, places=1)

    def test_full_agreement_with_extra_nmap(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(tcp_open=[22, 80])

        r = compare_scans(connect, nmap)

        # 1 agreed / 2 total = 50%
        self.assertAlmostEqual(r.concordance_pct, 50.0, places=1)


class TestFormatComparisonText(unittest.TestCase):
    """Tests for format_comparison_text output."""

    def test_basic_output(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[22, 443])

        r = compare_scans(connect, nmap, connect_duration_ms=2000.0)
        lines = format_comparison_text(r)

        text = "\n".join(lines)
        self.assertIn("SCAN COMPARISON", text)
        self.assertIn("Concordance", text)
        self.assertIn("Only Connect", text)
        self.assertIn("Only Nmap", text)

    def test_nmap_unavailable_output(self):
        connect = _connect_report(open_ports=[22])
        nmap = _nmap_report(available=False)

        r = compare_scans(connect, nmap)
        lines = format_comparison_text(r)

        text = "\n".join(lines)
        self.assertIn("not available", text)

    def test_perfect_agreement_output(self):
        connect = _connect_report(open_ports=[22, 80])
        nmap = _nmap_report(tcp_open=[22, 80])

        r = compare_scans(connect, nmap, connect_duration_ms=1500.0)
        lines = format_comparison_text(r)

        text = "\n".join(lines)
        self.assertIn("100.0%", text)
        # Should NOT have "Only Connect" or "Only Nmap" lines
        self.assertNotIn("Only Connect", text)
        self.assertNotIn("Only Nmap", text)


class TestPortDiscrepancy(unittest.TestCase):
    """Test PortDiscrepancy dataclass."""

    def test_construction(self):
        d = PortDiscrepancy(port=80, protocol="tcp",
                            connect_state="open", nmap_state="filtered")
        self.assertEqual(d.port, 80)
        self.assertEqual(d.connect_state, "open")
        self.assertEqual(d.nmap_state, "filtered")

    def test_frozen(self):
        d = PortDiscrepancy(port=80, protocol="tcp",
                            connect_state="open", nmap_state="closed")
        with self.assertRaises(AttributeError):
            d.port = 443  # type: ignore[misc]


class TestScanComparisonReportDefaults(unittest.TestCase):
    """Test ScanComparisonReport defaults."""

    def test_defaults(self):
        r = ScanComparisonReport(target=_TARGET)
        self.assertEqual(r.tcp_both_open, [])
        self.assertEqual(r.merged_tcp_open, [])
        self.assertAlmostEqual(r.concordance_pct, 0.0, places=1)
        self.assertTrue(r.nmap_available)
        self.assertFalse(r.connect_phantom)


if __name__ == "__main__":
    unittest.main()
