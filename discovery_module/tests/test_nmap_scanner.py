"""Tests for discovery_module.nmap_scanner — nmap wrapper."""

import ipaddress
import textwrap
import unittest
from unittest.mock import patch

from discovery_module.nmap_scanner import (
    CommandRunResult,
    NmapOsMatch,
    NmapPortResult,
    NmapScanConfig,
    NmapScanReport,
    _build_nmap_args,
    _parse_nmap_xml,
    find_nmap,
    nmap_is_available,
    nmap_scan,
)
from discovery_module.target_parser import Target

_TARGET = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")

# ---------------------------------------------------------------------------
# Sample nmap XML (minimal but realistic)
# ---------------------------------------------------------------------------
SAMPLE_XML = textwrap.dedent("""\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -sV -O -T4 -p 1-65535 -oX /tmp/x.xml 10.0.10.1"
         start="1714000000" version="7.80">
  <host starttime="1714000000" endtime="1714000010">
    <status state="up" reason="arp-response"/>
    <address addr="10.0.10.1" addrtype="ipv4"/>
    <hostnames><hostname name="myhost" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"
                 extrainfo="Ubuntu 3ubuntu0.10" tunnel=""/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="filtered" reason="no-response"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed" reason="reset"/>
      </port>
      <port protocol="udp" portid="53">
        <state state="open" reason="udp-response"/>
        <service name="domain"/>
      </port>
      <port protocol="udp" portid="161">
        <state state="open|filtered" reason="no-response"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.4 - 5.10" accuracy="95"/>
      <osmatch name="Linux 5.0" accuracy="88"/>
    </os>
  </host>
</nmaprun>
""")

EMPTY_XML = ""

MALFORMED_XML = "<broken><this is not valid XML"

NO_HOST_XML = textwrap.dedent("""\
<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap 10.0.10.1" version="7.80">
</nmaprun>
""")


# ===========================================================================
# Test cases
# ===========================================================================


class TestFindNmap(unittest.TestCase):
    """Tests for find_nmap / nmap_is_available."""

    @patch("shutil.which", return_value="/usr/bin/nmap")
    def test_find_on_path(self, _mock):
        self.assertEqual(find_nmap(), "/usr/bin/nmap")

    @patch("shutil.which", return_value=None)
    def test_not_found(self, _mock):
        self.assertIsNone(find_nmap())

    @patch("shutil.which", return_value="/usr/bin/nmap")
    def test_is_available_true(self, _mock):
        self.assertTrue(nmap_is_available())

    @patch("shutil.which", return_value=None)
    def test_is_available_false(self, _mock):
        self.assertFalse(nmap_is_available())

    def test_explicit_path_nonexistent(self):
        self.assertIsNone(find_nmap("/nonexistent/nmap"))


class TestBuildNmapArgs(unittest.TestCase):
    """Tests for _build_nmap_args CLI construction."""

    def _args(self, config=None, xml="/tmp/out.xml"):
        config = config or NmapScanConfig()
        return _build_nmap_args("10.0.10.1", config, xml)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_default_full_scan(self, _mock):
        args = self._args()
        self.assertEqual(args[0], "/usr/bin/nmap")
        self.assertIn("-T4", args)
        self.assertIn("-sS", args)
        self.assertIn("-sV", args)
        self.assertIn("-O", args)
        self.assertIn("-sU", args)
        self.assertIn("10.0.10.1", args)
        # Should have -oX with temp path
        idx = args.index("-oX")
        self.assertEqual(args[idx + 1], "/tmp/out.xml")

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_tcp_only_no_udp(self, _mock):
        config = NmapScanConfig(scan_type="tcp", udp_scan=False,
                                service_detection=False, os_detection=False)
        args = self._args(config)
        self.assertIn("-sS", args)
        self.assertNotIn("-sU", args)
        self.assertNotIn("-sV", args)
        self.assertNotIn("-O", args)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_connect_scan_fallback(self, _mock):
        config = NmapScanConfig(tcp_syn_scan=False)
        args = self._args(config)
        self.assertIn("-sT", args)
        self.assertNotIn("-sS", args)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_timing_template(self, _mock):
        config = NmapScanConfig(timing_template=2)
        args = self._args(config)
        self.assertIn("-T2", args)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_extra_args(self, _mock):
        config = NmapScanConfig(extra_args=["--open", "-v"])
        args = self._args(config)
        self.assertIn("--open", args)
        self.assertIn("-v", args)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_quick_scan_no_port_spec(self, _mock):
        """Quick scan should not include -p (uses nmap's default top 1000)."""
        config = NmapScanConfig(scan_type="quick", udp_scan=False)
        args = self._args(config)
        # Should NOT have -p because quick = nmap default top 1000
        port_args = [a for i, a in enumerate(args) if a == "-p"]
        self.assertEqual(len(port_args), 0)


class TestParseNmapXml(unittest.TestCase):
    """Tests for _parse_nmap_xml."""

    def test_full_parse(self):
        report = _parse_nmap_xml(SAMPLE_XML, _TARGET)
        self.assertEqual(report.nmap_version, "7.80")
        self.assertIn("nmap", report.command_line)

        # TCP
        self.assertEqual(report.tcp_open, [22, 80])
        self.assertEqual(report.tcp_filtered, [443])
        self.assertEqual(report.tcp_closed, [8080])

        # UDP
        self.assertEqual(report.udp_open, [53])
        self.assertEqual(report.udp_open_filtered, [161])

        # Ports list
        self.assertEqual(len(report.ports), 6)

        # OS
        self.assertEqual(len(report.os_matches), 2)
        self.assertEqual(report.os_guess, "Linux 5.4 - 5.10")
        best = max(report.os_matches, key=lambda m: m.accuracy)
        self.assertEqual(best.accuracy, 95)

        # Service map
        ssh_svc = report.service_map.get(("tcp", 22))
        self.assertIsNotNone(ssh_svc)
        self.assertEqual(ssh_svc["service_name"], "ssh")
        self.assertEqual(ssh_svc["product"], "OpenSSH")

    def test_empty_xml(self):
        report = _parse_nmap_xml(EMPTY_XML, _TARGET)
        self.assertIn("Empty XML", report.error)

    def test_malformed_xml(self):
        report = _parse_nmap_xml(MALFORMED_XML, _TARGET)
        self.assertIn("XML parse error", report.error)

    def test_no_host_element(self):
        report = _parse_nmap_xml(NO_HOST_XML, _TARGET)
        self.assertIn("No host element", report.error)

    def test_service_details_extracted(self):
        report = _parse_nmap_xml(SAMPLE_XML, _TARGET)
        ssh_port = [p for p in report.ports if p.port == 22 and p.protocol == "tcp"][0]
        self.assertEqual(ssh_port.service_name, "ssh")
        self.assertEqual(ssh_port.service_product, "OpenSSH")
        self.assertEqual(ssh_port.service_version, "8.9p1")
        self.assertEqual(ssh_port.service_extra, "Ubuntu 3ubuntu0.10")

    def test_deterministic_sort(self):
        """Port lists should be sorted regardless of XML element order."""
        report = _parse_nmap_xml(SAMPLE_XML, _TARGET)
        self.assertEqual(report.tcp_open, sorted(report.tcp_open))
        self.assertEqual(report.tcp_closed, sorted(report.tcp_closed))
        self.assertEqual(report.udp_open, sorted(report.udp_open))


class TestNmapScan(unittest.TestCase):
    """Tests for the nmap_scan entry-point with injected runners."""

    @patch("discovery_module.nmap_scanner.find_nmap", return_value=None)
    def test_nmap_not_available(self, _mock):
        report = nmap_scan(_TARGET)
        self.assertFalse(report.nmap_available)
        self.assertIn("not found", report.error)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_successful_scan_via_runner(self, _mock):
        """Inject a runner that writes our sample XML to the temp file."""

        def fake_runner(cmd, timeout):
            # Find the -oX argument to know where to write
            idx = list(cmd).index("-oX")
            xml_path = list(cmd)[idx + 1]
            with open(xml_path, "w") as f:
                f.write(SAMPLE_XML)
            return CommandRunResult(
                returncode=0, stdout="", stderr="", duration_ms=1234.0
            )

        report = nmap_scan(_TARGET, runner=fake_runner)
        self.assertTrue(report.nmap_available)
        self.assertIsNone(report.error)
        self.assertEqual(report.tcp_open, [22, 80])
        self.assertEqual(report.os_guess, "Linux 5.4 - 5.10")
        self.assertAlmostEqual(report.scan_duration_ms, 1234.0, places=0)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_nmap_nonzero_exit_no_ports(self, _mock):
        """Nmap exits non-zero and produces no ports → error is recorded."""

        def fail_runner(cmd, timeout):
            idx = list(cmd).index("-oX")
            xml_path = list(cmd)[idx + 1]
            with open(xml_path, "w") as f:
                f.write(NO_HOST_XML)
            return CommandRunResult(
                returncode=1, stdout="", stderr="Permission denied", duration_ms=100.0
            )

        report = nmap_scan(_TARGET, runner=fail_runner)
        self.assertIsNotNone(report.error)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_config_passthrough(self, _mock):
        """Verify custom config values are honoured."""
        calls = []

        def spy_runner(cmd, timeout):
            calls.append(list(cmd))
            idx = list(cmd).index("-oX")
            xml_path = list(cmd)[idx + 1]
            with open(xml_path, "w") as f:
                f.write(SAMPLE_XML)
            return CommandRunResult(
                returncode=0, stdout="", stderr="", duration_ms=500.0
            )

        config = NmapScanConfig(
            timing_template=2,
            tcp_syn_scan=False,
            udp_scan=False,
            service_detection=False,
            os_detection=False,
        )
        nmap_scan(_TARGET, config=config, runner=spy_runner)

        cmd = calls[0]
        self.assertIn("-T2", cmd)
        self.assertIn("-sT", cmd)
        self.assertNotIn("-sS", cmd)
        self.assertNotIn("-sU", cmd)
        self.assertNotIn("-sV", cmd)
        self.assertNotIn("-O", cmd)

    @patch("discovery_module.nmap_scanner.find_nmap", return_value="/usr/bin/nmap")
    def test_auto_fallback_to_connect_scan(self, _mock):
        """When SYN scan fails with 'root privileges' error, retry with -sT."""
        calls = []

        def fallback_runner(cmd, timeout):
            calls.append(list(cmd))
            idx = list(cmd).index("-oX")
            xml_path = list(cmd)[idx + 1]
            if "-sS" in cmd:
                # First call: SYN scan fails (not root)
                with open(xml_path, "w") as f:
                    f.write("")
                return CommandRunResult(
                    returncode=1, stdout="",
                    stderr="You requested a scan type which requires root privileges.\nQUITTING!",
                    duration_ms=50.0,
                )
            else:
                # Second call: connect scan succeeds
                with open(xml_path, "w") as f:
                    f.write(SAMPLE_XML)
                return CommandRunResult(
                    returncode=0, stdout="", stderr="", duration_ms=2000.0,
                )

        config = NmapScanConfig(tcp_syn_scan=True, os_detection=True, udp_scan=True)
        report = nmap_scan(_TARGET, config=config, runner=fallback_runner)

        # Should have been called twice: first -sS, then -sT
        self.assertEqual(len(calls), 2)
        self.assertIn("-sS", calls[0])
        self.assertIn("-sT", calls[1])
        self.assertNotIn("-sS", calls[1])
        # Fallback disables OS and UDP (both need root)
        self.assertNotIn("-O", calls[1])
        self.assertNotIn("-sU", calls[1])
        # Report should be successful from the second call
        self.assertTrue(report.nmap_available)
        self.assertEqual(report.tcp_open, [22, 80])


class TestNmapPortResult(unittest.TestCase):
    """Test dataclass construction and frozen properties."""

    def test_construction(self):
        pr = NmapPortResult(port=22, protocol="tcp", state="open",
                            service_name="ssh", service_product="OpenSSH")
        self.assertEqual(pr.port, 22)
        self.assertEqual(pr.service_product, "OpenSSH")

    def test_frozen(self):
        pr = NmapPortResult(port=80, protocol="tcp", state="open")
        with self.assertRaises(AttributeError):
            pr.port = 443  # type: ignore[misc]


class TestNmapOsMatch(unittest.TestCase):
    def test_frozen(self):
        m = NmapOsMatch(name="Linux 5.4", accuracy=95)
        self.assertEqual(m.name, "Linux 5.4")
        with self.assertRaises(AttributeError):
            m.accuracy = 50  # type: ignore[misc]


class TestNmapScanConfig(unittest.TestCase):
    """Test config defaults and presets."""

    def test_defaults(self):
        c = NmapScanConfig()
        self.assertEqual(c.scan_type, "full")
        self.assertTrue(c.tcp_syn_scan)
        self.assertTrue(c.udp_scan)
        self.assertTrue(c.service_detection)
        self.assertTrue(c.os_detection)
        self.assertEqual(c.timing_template, 4)
        self.assertEqual(c.timeout_seconds, 600.0)

    def test_custom_values(self):
        c = NmapScanConfig(
            scan_type="quick",
            tcp_syn_scan=False,
            udp_scan=False,
            timing_template=1,
            timeout_seconds=120.0,
        )
        self.assertEqual(c.scan_type, "quick")
        self.assertFalse(c.tcp_syn_scan)
        self.assertFalse(c.udp_scan)
        self.assertEqual(c.timing_template, 1)


class TestParseXmlEdgeCases(unittest.TestCase):
    """Edge cases in XML parsing."""

    def test_no_service_element(self):
        xml = textwrap.dedent("""\
        <?xml version="1.0"?>
        <nmaprun scanner="nmap" args="" version="7.80">
          <host>
            <ports>
              <port protocol="tcp" portid="9999">
                <state state="open"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """)
        report = _parse_nmap_xml(xml, _TARGET)
        self.assertEqual(report.tcp_open, [9999])
        svc = report.service_map[("tcp", 9999)]
        self.assertIsNone(svc["service_name"])

    def test_no_ports_element(self):
        xml = textwrap.dedent("""\
        <?xml version="1.0"?>
        <nmaprun scanner="nmap" args="" version="7.80">
          <host>
            <status state="up"/>
          </host>
        </nmaprun>
        """)
        report = _parse_nmap_xml(xml, _TARGET)
        self.assertEqual(report.tcp_open, [])
        self.assertEqual(report.ports, [])

    def test_no_os_element(self):
        xml = textwrap.dedent("""\
        <?xml version="1.0"?>
        <nmaprun scanner="nmap" args="" version="7.80">
          <host>
            <ports>
              <port protocol="tcp" portid="80"><state state="open"/></port>
            </ports>
          </host>
        </nmaprun>
        """)
        report = _parse_nmap_xml(xml, _TARGET)
        self.assertIsNone(report.os_guess)
        self.assertEqual(report.os_matches, [])

    def test_multiple_os_matches_best_selected(self):
        xml = textwrap.dedent("""\
        <?xml version="1.0"?>
        <nmaprun scanner="nmap" args="" version="7.80">
          <host>
            <ports/>
            <os>
              <osmatch name="Windows 10" accuracy="70"/>
              <osmatch name="Linux 5.15" accuracy="99"/>
              <osmatch name="FreeBSD 13" accuracy="85"/>
            </os>
          </host>
        </nmaprun>
        """)
        report = _parse_nmap_xml(xml, _TARGET)
        self.assertEqual(report.os_guess, "Linux 5.15")

    def test_udp_closed_state(self):
        xml = textwrap.dedent("""\
        <?xml version="1.0"?>
        <nmaprun scanner="nmap" args="" version="7.80">
          <host>
            <ports>
              <port protocol="udp" portid="123"><state state="closed"/></port>
            </ports>
          </host>
        </nmaprun>
        """)
        report = _parse_nmap_xml(xml, _TARGET)
        self.assertEqual(report.udp_closed, [123])
        self.assertEqual(report.udp_open, [])


if __name__ == "__main__":
    unittest.main()
