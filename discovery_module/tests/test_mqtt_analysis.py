import ipaddress
import unittest
from unittest.mock import patch

from discovery_module.mqtt_analysis import (
    MqttAnalysisConfig,
    MqttProbeResult,
    analyze_mqtt_from_tcp_scan,
    analyze_mqtt_services,
)
from discovery_module.target_parser import Target


class TestMqttAnalysis(unittest.TestCase):
    def test_mqtt_filters_ports(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.10"), kind="ip", source="10.0.0.10")
        calls = []

        def probe(host, port, config, service):
            calls.append((host, port, service))
            return MqttProbeResult(
                success=True,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                cert_pem=None,
                cert_sha256=None,
                connack_code=0,
                response_hex="deadbeef",
                error=None,
            )

        report = analyze_mqtt_services(
            target,
            ports=[1883, 9999, 18883],
            config=MqttAnalysisConfig(max_workers=1, mqtts_ports=(8883, 18883)),
            probe=probe,
        )

        self.assertEqual(len(report.results), 2)
        ports = {result.port for result in report.results}
        self.assertIn(1883, ports)
        self.assertIn(18883, ports)
        self.assertEqual(calls[0][1], 1883)

    def test_mqtt_from_scan(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.11"), kind="ip", source="10.0.0.11")

        def probe(host, port, config, service):
            return MqttProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                cert_pem=None,
                cert_sha256=None,
                connack_code=None,
                response_hex=None,
                error="no_response",
            )

        with patch("discovery_module.mqtt_analysis.scan_tcp_ports") as mocked_scan:
            mocked_scan.return_value.open_ports = [1883, 8883, 18883]

            _, report = analyze_mqtt_from_tcp_scan(
                target,
                analysis_config=MqttAnalysisConfig(max_workers=1, mqtts_ports=(8883, 18883)),
                probe=probe,
            )

        ports = {result.port for result in report.results}
        self.assertIn(1883, ports)
        self.assertIn(8883, ports)
        self.assertIn(18883, ports)


if __name__ == "__main__":
    unittest.main()
