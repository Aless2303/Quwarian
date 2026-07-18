import unittest

from discovery_module.udp_scanner import UdpProbe, UdpScanConfig
from discovery_module.udp_validation import validate_expected_udp


class TestUdpValidation(unittest.TestCase):
    def test_expected_udp_success(self) -> None:
        probes = [
            UdpProbe(name="dns", port=53, payloads=[b"x"]),
            UdpProbe(name="snmp", port=161, payloads=[b"x"]),
        ]
        expected = {"10.0.10.1": [53, 161]}

        def sender(host, port, payload, timeout):
            return b"ok"

        results = validate_expected_udp(
            expected,
            probes=probes,
            config=UdpScanConfig(retries=1),
            sender=sender,
        )
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].ok)

    def test_expected_udp_no_response(self) -> None:
        probes = [
            UdpProbe(name="dns", port=53, payloads=[b"x"]),
            UdpProbe(name="snmp", port=161, payloads=[b"x"]),
        ]
        expected = {"10.0.10.2": [53, 161]}

        def sender(host, port, payload, timeout):
            return None

        results = validate_expected_udp(
            expected,
            probes=probes,
            config=UdpScanConfig(retries=1),
            sender=sender,
        )
        self.assertFalse(results[0].ok)
        self.assertEqual(results[0].no_response_ports, [53, 161])

    def test_expected_udp_allow_no_response(self) -> None:
        probes = [
            UdpProbe(name="openvpn", port=1194, payloads=[b"x"]),
        ]
        expected = {"10.0.10.19": [{"port": 1194, "require_response": False}]}

        def sender(host, port, payload, timeout):
            return None

        results = validate_expected_udp(
            expected,
            probes=probes,
            config=UdpScanConfig(retries=1),
            sender=sender,
        )
        self.assertTrue(results[0].ok)
        self.assertEqual(results[0].allowed_no_response, [1194])


if __name__ == "__main__":
    unittest.main()
