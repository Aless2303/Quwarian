import base64
import hashlib
import ipaddress
import unittest
from unittest.mock import patch

from discovery_module.ssh_analysis import (
    SshAnalysisConfig,
    analyze_ssh_from_tcp_scan,
    analyze_ssh_services,
    filter_ssh_ports,
)
from discovery_module.target_parser import Target


class DummySocket:
    def close(self) -> None:
        return None


class FakeKey:
    def __init__(self, name: str, raw: bytes) -> None:
        self._name = name
        self._raw = raw

    def get_name(self) -> str:
        return self._name

    def asbytes(self) -> bytes:
        return self._raw


class FakeSecurityOptions:
    def __init__(self) -> None:
        self.kex = ["curve25519-sha256"]
        self.key_types = ["ssh-ed25519"]
        self.ciphers = ["aes128-ctr", "aes256-ctr"]
        self.macs = ["hmac-sha2-256"]
        self.compression = ["none"]


class FakeTransport:
    def __init__(self, sock: DummySocket, *, remote_kex_init=None) -> None:
        self.sock = sock
        self.remote_version = "SSH-2.0-OpenSSH_9.5"
        self.remote_kex_init = remote_kex_init
        self.banner_timeout = None
        self.auth_timeout = None
        self._closed = False
        self.security_options = FakeSecurityOptions()
        self.disabled_algorithms = {"pubkeys": ["ssh-dss"]}

    def start_client(self, timeout=None) -> None:
        return None

    def get_remote_server_key(self) -> FakeKey:
        return FakeKey("ssh-ed25519", b"key-data")

    def get_security_options(self) -> FakeSecurityOptions:
        return self.security_options

    def close(self) -> None:
        self._closed = True


class BrokenTransport(FakeTransport):
    def start_client(self, timeout=None) -> None:
        raise RuntimeError("boom")


class FlakyTransport(FakeTransport):
    def __init__(self, sock: DummySocket, *, fail: bool) -> None:
        super().__init__(sock)
        self._fail = fail

    def start_client(self, timeout=None) -> None:
        if self._fail:
            raise RuntimeError("Error reading SSH protocol banner")
        return None


class TestSshAnalysis(unittest.TestCase):
    def test_ssh_analysis_with_kex_init(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")
        remote_kex_init = {
            "kex_algorithms": ["curve25519-sha256"],
            "server_host_key_algorithms": ["ssh-ed25519"],
            "encryption_algorithms_client_to_server": ["aes128-ctr"],
            "encryption_algorithms_server_to_client": ["aes128-ctr"],
            "mac_algorithms_client_to_server": ["hmac-sha2-256"],
            "mac_algorithms_server_to_client": ["hmac-sha2-256"],
            "compression_algorithms_client_to_server": ["none"],
            "compression_algorithms_server_to_client": ["none"],
        }

        def socket_factory(addr, timeout):
            return DummySocket()

        def transport_factory(sock):
            return FakeTransport(sock, remote_kex_init=remote_kex_init)

        report = analyze_ssh_services(
            target,
            ports=[22],
            config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1),
            socket_factory=socket_factory,
            transport_factory=transport_factory,
        )

        self.assertEqual(len(report.results), 1)
        result = report.results[0]
        self.assertTrue(result.success)
        self.assertEqual(result.banner, "SSH-2.0-OpenSSH_9.5")
        self.assertEqual(result.host_key_type, "ssh-ed25519")

        expected_fp = base64.b64encode(hashlib.sha256(b"key-data").digest()).decode("ascii").rstrip("=")
        self.assertEqual(result.host_key_fingerprint, f"SHA256:{expected_fp}")
        self.assertEqual(result.kex_algorithms, ["curve25519-sha256"])
        self.assertEqual(result.ciphers_c2s, ["aes128-ctr"])

    def test_ssh_analysis_security_options_fallback(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.2"), kind="ip", source="10.0.0.2")

        def socket_factory(addr, timeout):
            return DummySocket()

        def transport_factory(sock):
            return FakeTransport(sock, remote_kex_init=None)

        report = analyze_ssh_services(
            target,
            ports=[2222],
            config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1),
            socket_factory=socket_factory,
            transport_factory=transport_factory,
        )

        result = report.results[0]
        self.assertTrue(result.success)
        self.assertEqual(result.kex_algorithms, ["curve25519-sha256"])
        self.assertEqual(result.ciphers_c2s, ["aes128-ctr", "aes256-ctr"])
        self.assertEqual(result.macs_s2c, ["hmac-sha2-256"])

    def test_ssh_analysis_failure(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.3"), kind="ip", source="10.0.0.3")

        def socket_factory(addr, timeout):
            return DummySocket()

        def transport_factory(sock):
            return BrokenTransport(sock, remote_kex_init=None)

        report = analyze_ssh_services(
            target,
            ports=[22],
            config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1),
            socket_factory=socket_factory,
            transport_factory=transport_factory,
        )

        result = report.results[0]
        self.assertFalse(result.success)
        self.assertIn("boom", result.error or "")

    def test_legacy_hostkey_enabled(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.4"), kind="ip", source="10.0.0.4")

        def socket_factory(addr, timeout):
            return DummySocket()

        transport = FakeTransport(DummySocket())

        def transport_factory(sock):
            return transport

        report = analyze_ssh_services(
            target,
            ports=[22],
            config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1, allow_legacy_hostkeys=True),
            socket_factory=socket_factory,
            transport_factory=transport_factory,
        )

        self.assertIn("ssh-dss", transport.security_options.key_types)
        self.assertNotIn("ssh-dss", transport.disabled_algorithms.get("pubkeys", []))
        self.assertTrue(report.results[0].success)

    def test_retry_on_banner_error(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.5"), kind="ip", source="10.0.0.5")

        def socket_factory(addr, timeout):
            return DummySocket()

        calls = {"count": 0}

        def transport_factory(sock):
            calls["count"] += 1
            return FlakyTransport(sock, fail=calls["count"] == 1)

        report = analyze_ssh_services(
            target,
            ports=[22],
            config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1, retries=1),
            socket_factory=socket_factory,
            transport_factory=transport_factory,
        )

        self.assertTrue(report.results[0].success)

    def test_fallback_keyscan_on_incompatible_peer(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.6"), kind="ip", source="10.0.0.6")

        def socket_factory(addr, timeout):
            return DummySocket()

        class IncompatibleTransport(FakeTransport):
            def start_client(self, timeout=None) -> None:
                raise RuntimeError("Incompatible ssh peer (no acceptable host key)")

        def transport_factory(sock):
            return IncompatibleTransport(sock)

        mock_keyscan = "10.0.0.6 ssh-dss AAAAB3NzaC1kc3MAAACBAJc="

        with patch("discovery_module.ssh_analysis.subprocess.run") as mocked_run, patch(
            "discovery_module.ssh_analysis.socket.create_connection"
        ) as mocked_conn:
            mocked_run.return_value.stdout = mock_keyscan
            mocked_run.return_value.returncode = 0
            mocked_run.return_value.stderr = ""
            socket_ctx = mocked_conn.return_value.__enter__.return_value
            socket_ctx.recv.side_effect = [b"SSH-2.0-Test\r\n", b""]
            socket_ctx.sendall.return_value = None
            socket_ctx.sendall.return_value = None

            report = analyze_ssh_services(
                target,
                ports=[22],
                config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1, allow_legacy_hostkeys=True),
                socket_factory=socket_factory,
                transport_factory=transport_factory,
            )

        result = report.results[0]
        self.assertTrue(result.success)
        self.assertEqual(result.host_key_type, "ssh-dss")
        self.assertEqual(result.banner, "SSH-2.0-Test")
        self.assertEqual(result.host_key_algorithms, ["ssh-dss"])

    def test_fallback_keyscan_on_no_session(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.7"), kind="ip", source="10.0.0.7")

        def socket_factory(addr, timeout):
            return DummySocket()

        class NoSessionTransport(FakeTransport):
            def start_client(self, timeout=None) -> None:
                raise RuntimeError("No existing session")

        def transport_factory(sock):
            return NoSessionTransport(sock)

        mock_keyscan = "10.0.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEE="

        with patch("discovery_module.ssh_analysis.subprocess.run") as mocked_run, patch(
            "discovery_module.ssh_analysis.socket.create_connection"
        ) as mocked_conn:
            mocked_run.return_value.stdout = mock_keyscan
            mocked_run.return_value.returncode = 0
            mocked_run.return_value.stderr = ""
            socket_ctx = mocked_conn.return_value.__enter__.return_value
            socket_ctx.recv.side_effect = [b"SSH-2.0-Test\r\n", b""]

            report = analyze_ssh_services(
                target,
                ports=[22],
                config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1),
                socket_factory=socket_factory,
                transport_factory=transport_factory,
            )

        result = report.results[0]
        self.assertTrue(result.success)
        self.assertEqual(result.host_key_type, "ssh-ed25519")
        self.assertEqual(result.host_key_algorithms, ["ssh-ed25519"])

    def test_fallback_keyscan_multiple_key_types(self) -> None:
        """Keyscan fallback should report ALL host key types the server offers."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.12"), kind="ip", source="10.0.0.12")

        def socket_factory(addr, timeout):
            return DummySocket()

        class IncompatibleTransport(FakeTransport):
            def start_client(self, timeout=None) -> None:
                raise RuntimeError("Incompatible ssh peer (no acceptable host key)")

        def transport_factory(sock):
            return IncompatibleTransport(sock)

        # Server advertises three key types
        mock_keyscan = (
            "10.0.0.12 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEE=\n"
            "10.0.0.12 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ==\n"
            "10.0.0.12 ssh-dss AAAAB3NzaC1kc3MAAACBAJc="
        )

        with patch("discovery_module.ssh_analysis.subprocess.run") as mocked_run, patch(
            "discovery_module.ssh_analysis.socket.create_connection"
        ) as mocked_conn:
            mocked_run.return_value.stdout = mock_keyscan
            mocked_run.return_value.returncode = 0
            mocked_run.return_value.stderr = ""
            socket_ctx = mocked_conn.return_value.__enter__.return_value
            socket_ctx.recv.side_effect = [b"SSH-2.0-OldServer\r\n", b""]
            socket_ctx.sendall.return_value = None

            report = analyze_ssh_services(
                target,
                ports=[22],
                config=SshAnalysisConfig(timeout_seconds=1.0, max_workers=1),
                socket_factory=socket_factory,
                transport_factory=transport_factory,
            )

        result = report.results[0]
        self.assertTrue(result.success)
        # First key type becomes the "negotiated" one
        self.assertEqual(result.host_key_type, "ssh-ed25519")
        self.assertEqual(result.banner, "SSH-2.0-OldServer")
        # All three key types reported
        self.assertEqual(
            result.host_key_algorithms,
            ["ssh-ed25519", "ssh-rsa", "ssh-dss"],
        )

    def test_analyze_from_tcp_scan(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.8"), kind="ip", source="10.0.0.8")

        with patch("discovery_module.ssh_analysis.scan_tcp_ports") as mocked_scan, patch(
            "discovery_module.ssh_analysis.analyze_ssh_services"
        ) as mocked_analysis:
            mocked_scan.return_value.open_ports = [22, 2222]
            mocked_scan.return_value.phantom_detected = False
            mocked_scan.return_value.phantom_details = None
            mocked_analysis.return_value = analyze_ssh_services(
                target,
                ports=[],
                config=SshAnalysisConfig(max_workers=1),
            )

            scan_report, analysis_report = analyze_ssh_from_tcp_scan(
                target,
                tcp_config=None,
                analysis_config=SshAnalysisConfig(max_workers=1),
            )

        self.assertEqual(scan_report.open_ports, [22, 2222])
        mocked_analysis.assert_called_once()
        self.assertEqual(analysis_report.target, target)

    def test_analyze_from_tcp_scan_prefilter(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.9"), kind="ip", source="10.0.0.9")

        with patch("discovery_module.ssh_analysis.scan_tcp_ports") as mocked_scan, patch(
            "discovery_module.ssh_analysis._read_banner_line"
        ) as mocked_banner, patch("discovery_module.ssh_analysis._ssh_keyscan") as mocked_keyscan, patch(
            "discovery_module.ssh_analysis.analyze_ssh_services"
        ) as mocked_analysis:
            mocked_scan.return_value.open_ports = [22, 80]
            mocked_scan.return_value.phantom_detected = False
            mocked_scan.return_value.phantom_details = None
            mocked_banner.side_effect = ["SSH-2.0-Test", None]
            mocked_keyscan.return_value = None
            mocked_analysis.return_value = analyze_ssh_services(
                target,
                ports=[],
                config=SshAnalysisConfig(max_workers=1),
            )

            scan_report, _ = analyze_ssh_from_tcp_scan(
                target,
                analysis_config=SshAnalysisConfig(max_workers=1),
            )

        self.assertEqual(scan_report.open_ports, [22, 80])
        mocked_analysis.assert_called_once()
        args, _ = mocked_analysis.call_args
        self.assertEqual(args[1], [22])

    def test_filter_ssh_ports_prefilter(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.10"), kind="ip", source="10.0.0.10")
        config = SshAnalysisConfig(timeout_seconds=1.0, banner_timeout_seconds=1.0)

        with patch("discovery_module.ssh_analysis._read_banner_line") as mocked_banner, patch(
            "discovery_module.ssh_analysis._ssh_keyscan"
        ) as mocked_keyscan:
            mocked_banner.side_effect = ["SSH-2.0-Test", None]
            mocked_keyscan.return_value = ("ssh-ed25519", "SHA256:abc")
            ports = filter_ssh_ports(target, [22, 2222], config=config)

        self.assertEqual(ports, [22, 2222])

    def test_filter_ssh_ports_no_prefilter(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.11"), kind="ip", source="10.0.0.11")
        config = SshAnalysisConfig(require_ssh_banner=False)
        self.assertEqual(filter_ssh_ports(target, [22, 80], config=config), [22, 80])


if __name__ == "__main__":
    unittest.main()
