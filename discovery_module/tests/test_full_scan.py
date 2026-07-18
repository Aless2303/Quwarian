"""Tests for scripts/run_full_scan.py — target expansion, arg parsing, flow logic."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from unittest import mock

import pytest

# Ensure project root is on sys.path.
_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import importlib, importlib.util

_SCRIPT_PATH = Path(_PROJECT_ROOT) / "scripts" / "run_full_scan.py"
_spec = importlib.util.spec_from_file_location("run_full_scan", _SCRIPT_PATH)
full_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(full_scan)

# Pull out helpers to test.
expand_targets = full_scan.expand_targets
_expand_single = full_scan._expand_single
parse_args = full_scan.parse_args
ALL_MODULES = full_scan.ALL_MODULES
_needs_tcp = full_scan._needs_tcp
scan_single_ip = full_scan.scan_single_ip


# ---- expand_targets tests ------------------------------------------------

class TestExpandSingle:
    def test_plain_ip(self):
        assert _expand_single("10.0.10.252") == ["10.0.10.252"]

    def test_cidr_slash32(self):
        result = _expand_single("10.0.10.252/32")
        assert result == ["10.0.10.252"]

    def test_cidr_slash30(self):
        result = _expand_single("10.0.10.0/30")
        assert result == ["10.0.10.1", "10.0.10.2"]

    def test_cidr_slash24_count(self):
        result = _expand_single("10.0.10.0/24")
        assert len(result) == 254

    def test_range(self):
        result = _expand_single("10.0.10.1-10.0.10.5")
        assert result == [
            "10.0.10.1", "10.0.10.2", "10.0.10.3", "10.0.10.4", "10.0.10.5",
        ]

    def test_range_reversed(self):
        result = _expand_single("10.0.10.5-10.0.10.3")
        assert result == ["10.0.10.3", "10.0.10.4", "10.0.10.5"]

    def test_empty_string(self):
        assert _expand_single("") == []

    def test_invalid_ip(self):
        assert _expand_single("not-an-ip") == []

    def test_invalid_cidr(self):
        assert _expand_single("999.999.999.0/24") == []

    def test_invalid_range(self):
        assert _expand_single("10.0.10.1-garbage") == []


class TestExpandTargets:
    def test_single_ip(self):
        assert expand_targets(["10.0.10.1"]) == ["10.0.10.1"]

    def test_multiple_ips(self):
        assert expand_targets(["10.0.10.1", "10.0.10.2"]) == ["10.0.10.1", "10.0.10.2"]

    def test_dedup(self):
        assert expand_targets(["10.0.10.1", "10.0.10.1"]) == ["10.0.10.1"]

    def test_cidr_plus_ip_dedup(self):
        result = expand_targets(["10.0.10.0/30", "10.0.10.1"])
        assert result.count("10.0.10.1") == 1

    def test_mixed_targets(self):
        result = expand_targets(["192.168.0.1", "10.0.0.1-10.0.0.3", "172.16.0.0/30"])
        assert result == [
            "192.168.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.3",
            "172.16.0.1", "172.16.0.2",
        ]

    def test_empty_list(self):
        assert expand_targets([]) == []

    def test_all_invalid(self):
        assert expand_targets(["bad", "worse"]) == []


# ---- parse_args tests ----------------------------------------------------

class TestParseArgs:
    def test_defaults(self):
        ns = parse_args(["10.0.10.1"])
        assert ns.targets == ["10.0.10.1"]
        assert ns.modules == ["all"]
        assert ns.tcp_timeout == 3.0
        assert ns.db_dsn is None
        assert ns.no_db_auto_setup is False

    def test_multiple_targets(self):
        ns = parse_args(["10.0.10.1", "10.0.10.2"])
        assert ns.targets == ["10.0.10.1", "10.0.10.2"]

    def test_module_selection(self):
        ns = parse_args(["10.0.10.1", "--modules", "tcp", "ssh"])
        assert ns.modules == ["tcp", "ssh"]

    def test_db_dsn(self):
        dsn = "postgresql://user:pw@localhost/mydb"
        ns = parse_args(["10.0.10.1", "--db-dsn", dsn])
        assert ns.db_dsn == dsn

    def test_no_db_auto_setup(self):
        ns = parse_args(["10.0.10.1", "--no-db-auto-setup"])
        assert ns.no_db_auto_setup is True

    def test_timeout_overrides(self):
        ns = parse_args(["10.0.10.1", "--tcp-timeout", "2.5", "--ssh-timeout", "10"])
        assert ns.tcp_timeout == 2.5
        assert ns.ssh_timeout == 10.0

    def test_extra_db_ports_default_empty(self):
        ns = parse_args(["10.0.10.1"])
        assert ns.extra_db_ports == ""

    def test_extra_db_ports_set(self):
        ns = parse_args(["10.0.10.1", "--extra-db-ports", "15432:postgresql,33060:mysql"])
        assert ns.extra_db_ports == "15432:postgresql,33060:mysql"

    def test_extra_mqtt_ports_default_empty(self):
        ns = parse_args(["10.0.10.1"])
        assert ns.extra_mqtt_ports == ""

    def test_extra_mqtt_ports_set(self):
        ns = parse_args(["10.0.10.1", "--extra-mqtt-ports", "18883:mqtts,11883:mqtt"])
        assert ns.extra_mqtt_ports == "18883:mqtts,11883:mqtt"

    def test_xmpp_domain_default_none(self):
        ns = parse_args(["10.0.10.1"])
        assert ns.xmpp_domain is None

    def test_xmpp_domain_set(self):
        ns = parse_args(["10.0.10.1", "--xmpp-domain", "chat.example.com"])
        assert ns.xmpp_domain == "chat.example.com"


# ---- _parse_extra_service_ports tests ------------------------------------

_parse_extra_service_ports = full_scan._parse_extra_service_ports


class TestParseExtraServicePorts:
    def test_empty_string(self):
        assert _parse_extra_service_ports("") == {}

    def test_single_port(self):
        assert _parse_extra_service_ports("15432:postgresql") == {15432: "postgresql"}

    def test_multiple_ports(self):
        result = _parse_extra_service_ports("15432:postgresql,33060:mysql")
        assert result == {15432: "postgresql", 33060: "mysql"}

    def test_whitespace_handling(self):
        result = _parse_extra_service_ports("  15432 : PostgreSQL , 33060:MYSQL  ")
        assert result == {15432: "postgresql", 33060: "mysql"}

    def test_invalid_format_no_colon(self):
        with pytest.raises(ValueError, match="Invalid extra port spec"):
            _parse_extra_service_ports("15432")


# ---- _needs_tcp tests ----------------------------------------------------

class TestNeedsTcp:
    def test_tcp_alone(self):
        assert not _needs_tcp(["tcp"])  # tcp already triggers its own scan

    def test_ssh_needs_tcp(self):
        assert _needs_tcp(["ssh"])

    def test_tls_needs_tcp(self):
        assert _needs_tcp(["tls"])

    def test_udp_alone_no_tcp(self):
        assert not _needs_tcp(["udp"])

    def test_quic_alone_no_tcp(self):
        assert not _needs_tcp(["quic"])

    def test_certificate_needs_tcp(self):
        assert _needs_tcp(["certificate"])


# ---- scan_single_ip flow test (mocked) -----------------------------------

class TestScanSingleIpFlow:
    """Verify that scan_single_ip calls scan_tcp_ports only ONCE."""

    def _make_args(self, **overrides):
        defaults = dict(
            tcp_timeout=1.0, tcp_workers=200, no_phantom=True,
            udp_timeout=2.0, udp_retries=2,
            udp_scan_mode="all", udp_scan_ports=None,
            udp_scan_timeout=2.0, udp_scan_workers=300,
            udp_scan_retries=2, udp_scan_max_open_filtered=500,
            ssh_timeout=6.0, tls_timeout=12.0, starttls_timeout=12.0,
            xmpp_domain=None,
            db_crypto_timeout=8.0, extra_db_ports="",
            mqtt_timeout=6.0, mqtts_ports="8883", extra_mqtt_ports="",
            other_timeout=6.0, other_retries=3, snmp_community="public",
            vpn_udp_ports="500,4500,1194,51820", vpn_timeout=8.0,
            vpn_udp_retries=5,
            quic_udp_ports="443,8080,9443", quic_timeout=6.0,
            quic_retries=5, quic_min_size=1200,
            db_dsn=None, no_db_auto_setup=False,
            no_host_discovery=True,
            no_nmap=True,
        )
        defaults.update(overrides)
        return argparse.Namespace(**defaults)

    @mock.patch.object(full_scan, "scan_tcp_ports")
    @mock.patch.object(full_scan, "analyze_ssh_services")
    @mock.patch.object(full_scan, "filter_ssh_ports")
    @mock.patch.object(full_scan, "analyze_tls_services")
    def test_tcp_called_once_for_tcp_ssh_tls(
        self, mock_tls, mock_filter_ssh, mock_ssh, mock_tcp
    ):
        """When modules = [tcp, ssh, tls], scan_tcp_ports is called exactly ONCE."""
        # Set up mock returns
        mock_report = mock.MagicMock()
        mock_report.open_ports = [22, 443]
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        mock_filter_ssh.return_value = [22]

        ssh_result = mock.MagicMock()
        ssh_result.port = 22
        ssh_result.success = True
        ssh_result.banner = "SSH-2.0-Test"
        ssh_result.host_key_type = "ssh-ed25519"
        ssh_result.host_key_fingerprint = "SHA256:test"
        ssh_result.kex_algorithms = []
        ssh_result.host_key_algorithms = []
        ssh_result.ciphers_c2s = []
        ssh_result.ciphers_s2c = []
        ssh_result.macs_c2s = []
        ssh_result.macs_s2c = []
        ssh_report = mock.MagicMock()
        ssh_report.results = [ssh_result]
        mock_ssh.return_value = ssh_report

        tls_result = mock.MagicMock()
        tls_result.port = 443
        tls_result.success = True
        tls_result.tls_version = "TLSv1.3"
        tls_result.cipher_name = "TLS_AES_256_GCM_SHA384"
        tls_result.cipher_bits = 256
        tls_report = mock.MagicMock()
        tls_report.results = [tls_result]
        mock_tls.return_value = tls_report

        args = self._make_args()
        results = scan_single_ip("10.0.10.252", ["tcp", "ssh", "tls"], args)

        # THE KEY ASSERTION: TCP scan called only ONCE
        assert mock_tcp.call_count == 1

        # SSH and TLS both received the ports from that single scan
        mock_filter_ssh.assert_called_once()
        mock_ssh.assert_called_once()
        mock_tls.assert_called_once()

        # Results contain the open ports
        assert results["open_ports"] == [22, 443]

    @mock.patch.object(full_scan, "scan_tcp_ports")
    def test_tcp_not_called_for_udp_quic_only(self, mock_tcp):
        """When modules = [udp, quic], scan_tcp_ports is NOT called."""
        args = self._make_args()
        with mock.patch.object(full_scan, "scan_udp_probes") as mock_udp, \
             mock.patch.object(full_scan, "scan_udp_ports") as mock_udp_disc, \
             mock.patch.object(full_scan, "classify_udp_services") as mock_udp_class, \
             mock.patch.object(full_scan, "analyze_quic_services") as mock_quic:
            mock_udp_report = mock.MagicMock()
            mock_udp_report.results = []
            mock_udp.return_value = mock_udp_report

            mock_disc_report = mock.MagicMock()
            mock_disc_report.open_ports = []
            mock_disc_report.open_filtered_ports = []
            mock_udp_disc.return_value = mock_disc_report

            mock_class_report = mock.MagicMock()
            mock_class_report.classified = []
            mock_class_report.unclassified = []
            mock_class_report.service_map = {}
            mock_udp_class.return_value = mock_class_report

            mock_quic_report = mock.MagicMock()
            mock_quic_report.results = []
            mock_quic.return_value = mock_quic_report

            scan_single_ip("10.0.10.1", ["udp", "quic"], args)

        mock_tcp.assert_not_called()

    @mock.patch.object(full_scan, "scan_tcp_ports")
    @mock.patch.object(full_scan, "analyze_tls_services")
    @mock.patch.object(full_scan, "analyze_starttls_services")
    @mock.patch.object(full_scan, "analyze_db_crypto_services")
    @mock.patch.object(full_scan, "analyze_mqtt_services")
    @mock.patch.object(full_scan, "analyze_other_services")
    @mock.patch.object(full_scan, "analyze_vpn_services")
    @mock.patch.object(full_scan, "analyze_quic_services")
    @mock.patch.object(full_scan, "filter_ssh_ports")
    @mock.patch.object(full_scan, "analyze_ssh_services")
    @mock.patch.object(full_scan, "scan_udp_probes")
    @mock.patch.object(full_scan, "scan_udp_ports")
    @mock.patch.object(full_scan, "classify_udp_services")
    @mock.patch.object(full_scan, "collect_certificate_sources")
    @mock.patch.object(full_scan, "analyze_certificates")
    def test_all_modules_tcp_called_once(
        self, mock_certs, mock_cert_src, mock_udp_class, mock_udp_disc,
        mock_udp, mock_ssh, mock_filter_ssh,
        mock_quic, mock_vpn, mock_other, mock_mqtt, mock_db_crypto,
        mock_starttls, mock_tls, mock_tcp,
    ):
        """With all modules, scan_tcp_ports is still called exactly ONCE."""
        mock_report = mock.MagicMock()
        mock_report.open_ports = [22]
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        mock_filter_ssh.return_value = []

        # Make each analyzer return empty results
        for m in [mock_tls, mock_starttls, mock_db_crypto, mock_mqtt, mock_other, mock_vpn, mock_quic]:
            r = mock.MagicMock()
            r.results = []
            m.return_value = r

        mock_udp_report = mock.MagicMock()
        mock_udp_report.results = []
        mock_udp.return_value = mock_udp_report

        mock_disc_report = mock.MagicMock()
        mock_disc_report.open_ports = []
        mock_disc_report.open_filtered_ports = []
        mock_udp_disc.return_value = mock_disc_report

        mock_class_report = mock.MagicMock()
        mock_class_report.classified = []
        mock_class_report.unclassified = []
        mock_class_report.service_map = {}
        mock_udp_class.return_value = mock_class_report

        mock_cert_src.return_value = []
        mock_cert_report = mock.MagicMock()
        mock_cert_report.results = []
        mock_certs.return_value = mock_cert_report

        args = self._make_args()
        all_modules = [m for m in ALL_MODULES if m != "topology"]
        scan_single_ip("10.0.10.1", all_modules, args)

        # THE KEY ASSERTION
        assert mock_tcp.call_count == 1

    @mock.patch.object(full_scan, "scan_tcp_ports")
    def test_no_ssh_when_no_open_ports(self, mock_tcp):
        """If TCP scan finds no open ports, SSH/TLS/etc are skipped entirely."""
        mock_report = mock.MagicMock()
        mock_report.open_ports = []
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        args = self._make_args()
        with mock.patch.object(full_scan, "analyze_ssh_services") as mock_ssh, \
             mock.patch.object(full_scan, "analyze_tls_services") as mock_tls:
            scan_single_ip("10.0.10.1", ["tcp", "ssh", "tls"], args)
            mock_ssh.assert_not_called()
            mock_tls.assert_not_called()

    @mock.patch.object(full_scan, "scan_tcp_ports")
    @mock.patch.object(full_scan, "analyze_vpn_services")
    @mock.patch.object(full_scan, "analyze_quic_services")
    @mock.patch.object(full_scan, "analyze_other_services")
    def test_vpn_quic_other_run_with_no_tcp_ports(
        self, mock_other, mock_quic, mock_vpn, mock_tcp,
    ):
        """VPN, QUIC, DNS and SNMP modules must run even when TCP finds 0 ports."""
        mock_report = mock.MagicMock()
        mock_report.open_ports = []
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        for m in [mock_vpn, mock_quic, mock_other]:
            r = mock.MagicMock()
            r.results = []
            m.return_value = r

        args = self._make_args()
        scan_single_ip("10.0.10.1", ["tcp", "vpn", "quic", "dns", "snmp"], args)

        mock_vpn.assert_called_once()
        mock_quic.assert_called_once()
        # dns and snmp each call analyze_other_services once → at least 1 call total
        assert mock_other.call_count >= 1

    @mock.patch.object(full_scan, "scan_tcp_ports")
    @mock.patch.object(full_scan, "analyze_vpn_services")
    def test_vpn_probes_udp_with_empty_tcp(self, mock_vpn, mock_tcp):
        """VPN module sends UDP probes even with 0 TCP open ports."""
        mock_report = mock.MagicMock()
        mock_report.open_ports = []
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        r = mock.MagicMock()
        r.results = []
        mock_vpn.return_value = r

        args = self._make_args()
        scan_single_ip("10.0.10.1", ["tcp", "vpn"], args)

        # Verify the ports list passed to analyze_vpn_services includes UDP ports
        call_args = mock_vpn.call_args
        # analyze_vpn_services(target, vpn_ports, config=...) → positional arg [1]
        ports_arg = call_args[0][1]
        udp_ports = [p for p in ports_arg if p[0] == "udp"]
        assert len(udp_ports) >= 1, "VPN must probe UDP ports even with empty TCP"

    @mock.patch.object(full_scan, "scan_tcp_ports")
    @mock.patch.object(full_scan, "analyze_starttls_services")
    def test_xmpp_domain_passed_to_starttls(self, mock_starttls, mock_tcp):
        """--xmpp-domain is forwarded to StarttlsAnalysisConfig."""
        mock_report = mock.MagicMock()
        mock_report.open_ports = [5222]
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        r = mock.MagicMock()
        r.results = []
        mock_starttls.return_value = r

        args = self._make_args(xmpp_domain="chat.example.com")
        scan_single_ip("10.0.10.1", ["tcp", "starttls"], args)

        mock_starttls.assert_called_once()
        cfg = mock_starttls.call_args[1]["config"]
        assert cfg.xmpp_domain == "chat.example.com"

    @mock.patch.object(full_scan, "scan_tcp_ports")
    @mock.patch.object(full_scan, "analyze_starttls_services")
    def test_xmpp_domain_none_by_default(self, mock_starttls, mock_tcp):
        """When --xmpp-domain is not provided, config.xmpp_domain is None."""
        mock_report = mock.MagicMock()
        mock_report.open_ports = [25]
        mock_report.phantom_detected = False
        mock_report.phantom_details = None
        mock_tcp.return_value = mock_report

        r = mock.MagicMock()
        r.results = []
        mock_starttls.return_value = r

        args = self._make_args()
        scan_single_ip("10.0.10.1", ["tcp", "starttls"], args)

        mock_starttls.assert_called_once()
        cfg = mock_starttls.call_args[1]["config"]
        assert cfg.xmpp_domain is None


# ---- DNS / SNMP / RDP focused tests ----------------------------------------

class TestRunDnsSnmpRdp:
    """Unit tests for _run_dns, _run_snmp, _run_rdp helpers."""

    def _make_target(self, ip="10.0.0.1"):
        import ipaddress
        from discovery_module.target_parser import Target
        return Target(
            value=ipaddress.IPv4Address(ip),
            kind="ip",
            source=ip,
        )

    def _make_args(self, snmp_community="public"):
        return argparse.Namespace(
            other_timeout=3,
            other_retries=1,
            snmp_community=snmp_community,
        )

    @mock.patch.object(full_scan, "analyze_other_services")
    def test_run_dns_always_probes_udp53(self, mock_analyze):
        """_run_dns probes UDP 53 even when no TCP open ports."""
        r = mock.MagicMock()
        r.results = []
        mock_analyze.return_value = r

        target = self._make_target()
        full_scan._run_dns(target, [], "10.0.0.1", self._make_args())

        mock_analyze.assert_called_once()
        ports_arg = mock_analyze.call_args[0][1]
        assert ("udp", 53) in ports_arg

    @mock.patch.object(full_scan, "analyze_other_services")
    def test_run_dns_adds_tcp53_when_port_open(self, mock_analyze):
        """_run_dns adds TCP 53 when port 53 is in open_ports."""
        r = mock.MagicMock()
        r.results = []
        mock_analyze.return_value = r

        target = self._make_target()
        full_scan._run_dns(target, [53], "10.0.0.1", self._make_args())

        ports_arg = mock_analyze.call_args[0][1]
        assert ("udp", 53) in ports_arg
        assert ("tcp", 53) in ports_arg

    @mock.patch.object(full_scan, "analyze_other_services")
    def test_run_snmp_probes_udp161(self, mock_analyze):
        """_run_snmp always probes UDP 161."""
        r = mock.MagicMock()
        r.results = []
        mock_analyze.return_value = r

        target = self._make_target()
        full_scan._run_snmp(target, [], "10.0.0.1", self._make_args())

        mock_analyze.assert_called_once()
        ports_arg = mock_analyze.call_args[0][1]
        assert ("udp", 161) in ports_arg

    @mock.patch.object(full_scan, "analyze_other_services")
    def test_run_snmp_passes_community(self, mock_analyze):
        """_run_snmp forwards snmp_community into OtherServicesConfig."""
        r = mock.MagicMock()
        r.results = []
        mock_analyze.return_value = r

        target = self._make_target()
        full_scan._run_snmp(target, [], "10.0.0.1", self._make_args(snmp_community="private"))

        config_arg = mock_analyze.call_args[1]["config"]
        assert config_arg.snmp_community == "private"

    @mock.patch.object(full_scan, "analyze_other_services")
    def test_run_rdp_skips_when_no_relevant_ports(self, mock_analyze):
        """_run_rdp returns empty report and never calls analyze when no 3389/853."""
        target = self._make_target()
        report, lines = full_scan._run_rdp(target, [22, 80], "10.0.0.1", self._make_args())

        mock_analyze.assert_not_called()
        assert lines == []

    @mock.patch.object(full_scan, "analyze_other_services")
    def test_run_rdp_probes_3389(self, mock_analyze):
        """_run_rdp probes TCP 3389 when it is in open_ports."""
        r = mock.MagicMock()
        r.results = []
        mock_analyze.return_value = r

        target = self._make_target()
        full_scan._run_rdp(target, [3389], "10.0.0.1", self._make_args())

        mock_analyze.assert_called_once()
        ports_arg = mock_analyze.call_args[0][1]
        assert ("tcp", 3389) in ports_arg
