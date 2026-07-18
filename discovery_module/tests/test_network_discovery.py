import ipaddress
import unittest

from discovery_module.network_discovery import (
    NetworkDiscoveryConfig,
    discover_targets,
)
from discovery_module.target_parser import Target


class FakeRunner:
    def __init__(self, responses):
        self.responses = responses
        self.commands = []

    def __call__(self, command, timeout):
        self.commands.append(command)
        key = tuple(command)
        return self.responses[key]


class TestNetworkDiscovery(unittest.TestCase):
    def test_arp_short_circuits(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")
        responses = {
            ("arping", "-c", "1", "-w", "1", "10.0.10.1"): _result(0),
        }
        runner = FakeRunner(responses)
        report = discover_targets([target], config=NetworkDiscoveryConfig(timeout_seconds=1), runner=runner)

        self.assertEqual(len(report.alive_targets), 1)
        self.assertEqual(report.alive_targets[0], target)
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].method, "arp")
        self.assertEqual(runner.commands[0][0], "arping")

    def test_icmp_after_arp_fail(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.10.2"), kind="ip", source="10.0.10.2")
        responses = {
            ("arping", "-c", "1", "-w", "1", "10.0.10.2"): _result(1),
            ("ping", "-c", "1", "-W", "1", "10.0.10.2"): _result(0),
        }
        runner = FakeRunner(responses)
        report = discover_targets([target], config=NetworkDiscoveryConfig(timeout_seconds=1), runner=runner)

        self.assertEqual(len(report.alive_targets), 1)
        self.assertEqual(report.results[-1].method, "icmp")

    def test_tcp_fallback(self) -> None:
        target = Target(value="buc-router.local", kind="hostname", source="buc-router.local")
        responses = {
            ("ping", "-c", "1", "-W", "1", "buc-router.local"): _result(1),
        }
        runner = FakeRunner(responses)

        def tcp_connect(host, port, timeout):
            return host == "buc-router.local" and port == 443

        config = NetworkDiscoveryConfig(timeout_seconds=1, tcp_ports=(80, 443))
        report = discover_targets(
            [target],
            config=config,
            runner=runner,
            tcp_connector=tcp_connect,
        )

        self.assertEqual(len(report.alive_targets), 1)
        self.assertTrue(any(result.method == "tcp:443" and result.alive for result in report.results))


def _result(code: int):
    from discovery_module.network_discovery import CommandResult

    return CommandResult(returncode=code, stdout="", stderr="", duration_ms=1.0)


if __name__ == "__main__":
    unittest.main()
