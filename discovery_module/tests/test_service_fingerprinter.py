import ipaddress
import unittest
from unittest.mock import patch

from discovery_module.service_fingerprinter import (
    FingerprinterConfig,
    aggressive_fingerprint,
    aggressive_fingerprint_via_ssh,
)
from discovery_module.target_parser import Target


class TestServiceFingerprinter(unittest.TestCase):
    def test_ssh_banner_capture(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")

        def ssh_reader(host, port, timeout):
            return b"SSH-2.0-OpenSSH_9.0\r\n"

        with patch("discovery_module.service_fingerprinter._tcp_connect_check") as mocked_check:
            mocked_check.return_value = None
            report = aggressive_fingerprint(
                target,
                ports=[8022],
                config=FingerprinterConfig(ssh_ports=(8022,), tls_ports=()),
                ssh_reader=ssh_reader,
            )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].banner, "SSH-2.0-OpenSSH_9.0")
        self.assertTrue(report.results[0].success)

    def test_tls_handshake_capture(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.2"), kind="ip", source="10.0.10.2")

        def tls_handshake(host, port, timeout):
            return "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"

        with patch("discovery_module.service_fingerprinter._tcp_connect_check") as mocked_check:
            mocked_check.return_value = None
            report = aggressive_fingerprint(
                target,
                ports=[31337],
                config=FingerprinterConfig(ssh_ports=(), tls_ports=(31337,)),
                tls_handshake=tls_handshake,
            )

        self.assertEqual(report.results[0].protocol, "tls")
        self.assertTrue(
            report.results[0].banner.startswith("-----BEGIN CERTIFICATE-----")
            or report.results[0].banner == "tls:clienthello"
        )

    def test_non_matching_port_skipped(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.3"), kind="ip", source="10.0.10.3")

        report = aggressive_fingerprint(
            target,
            ports=[1234],
            config=FingerprinterConfig(ssh_ports=(8022,), tls_ports=(31337,)),
        )

        self.assertEqual(report.results, [])

    def test_tcp_connect_precheck_failure(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.6"), kind="ip", source="10.0.10.6")

        def ssh_reader(host, port, timeout):
            return b"SSH-2.0-Test"

        def tls_handshake(host, port, timeout):
            return "cert"

        with patch("discovery_module.service_fingerprinter._tcp_connect_check") as mocked_check:
            mocked_check.return_value = "refused"
            report = aggressive_fingerprint(
                target,
                ports=[8022],
                config=FingerprinterConfig(ssh_ports=(8022,), tls_ports=()),
                ssh_reader=ssh_reader,
                tls_handshake=tls_handshake,
            )

        self.assertEqual(report.results[0].success, False)
        self.assertIn("tcp_connect_failed", report.results[0].error or "")

    def test_ssh_hop_fingerprint(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.4"), kind="ip", source="10.0.10.4")

        mock_payload = (
            "[{\"port\": 8022, \"protocol\": \"ssh\", \"success\": true, "
            "\"banner\": \"SSH-2.0-Test\"}]"
        )

        with patch("discovery_module.service_fingerprinter.subprocess.run") as mocked_run:
            mocked_run.return_value.returncode = 0
            mocked_run.return_value.stdout = mock_payload
            mocked_run.return_value.stderr = ""

            report = aggressive_fingerprint_via_ssh(
                target,
                ports=[8022],
                config=FingerprinterConfig(ssh_ports=(8022,), tls_ports=()),
                ssh_user="ubuntu",
                ssh_host="10.0.0.10",
            )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].banner, "SSH-2.0-Test")

    def test_ssh_hop_empty_output(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.5"), kind="ip", source="10.0.10.5")

        with patch("discovery_module.service_fingerprinter.subprocess.run") as mocked_run:
            mocked_run.return_value.returncode = 0
            mocked_run.return_value.stdout = ""
            mocked_run.return_value.stderr = ""

            with self.assertRaises(RuntimeError):
                aggressive_fingerprint_via_ssh(
                    target,
                    ports=[8022],
                    config=FingerprinterConfig(ssh_ports=(8022,), tls_ports=()),
                    ssh_user="ubuntu",
                    ssh_host="10.0.0.10",
                )


if __name__ == "__main__":
    unittest.main()
