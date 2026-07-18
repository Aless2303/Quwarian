import ipaddress
import unittest

from discovery_module.quic_analysis import (
    QuicAnalysisConfig,
    QuicProbeResult,
    analyze_quic_services,
)
from discovery_module.target_parser import Target


class TestQuicAnalysis(unittest.TestCase):
    def test_quic_probe_injection(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")

        def probe(host, port, config):
            return QuicProbeResult(
                success=True,
                versions=["0x00000001"],
                response_hex="deadbeef",
                error=None,
            )

        report = analyze_quic_services(
            target,
            ports=[443],
            config=QuicAnalysisConfig(max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertTrue(report.results[0].success)

    def test_quic_probe_failure(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.2"), kind="ip", source="10.0.0.2")

        def probe(host, port, config):
            return QuicProbeResult(
                success=False,
                versions=[],
                response_hex=None,
                error="no_response",
            )

        report = analyze_quic_services(
            target,
            ports=[443],
            config=QuicAnalysisConfig(max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertFalse(report.results[0].success)


if __name__ == "__main__":
    unittest.main()
