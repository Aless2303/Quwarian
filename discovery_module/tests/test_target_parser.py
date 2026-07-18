import ipaddress
import unittest

from discovery_module.target_parser import parse_targets


class TestTargetParser(unittest.TestCase):
    def test_cidr_range_and_ip_dedup(self) -> None:
        targets = parse_targets("10.0.10.0/30, 10.0.10.1, 10.0.10.2-10.0.10.3")
        values = [str(t.value) for t in targets]
        self.assertEqual(values, ["10.0.10.1", "10.0.10.2", "10.0.10.3"])
        self.assertEqual({t.kind for t in targets}, {"cidr", "range"})

    def test_hostname_parsing(self) -> None:
        targets = parse_targets("buc-router.local")
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0].kind, "hostname")
        self.assertEqual(targets[0].value, "buc-router.local")

    def test_invalid_targets(self) -> None:
        with self.assertRaises(ValueError):
            parse_targets("10.0.10.999, 10.0.10.0/33")

    def test_range_order(self) -> None:
        targets = parse_targets("10.0.10.3-10.0.10.1")
        values = [t.value for t in targets]
        self.assertEqual(values, [
            ipaddress.IPv4Address("10.0.10.1"),
            ipaddress.IPv4Address("10.0.10.2"),
            ipaddress.IPv4Address("10.0.10.3"),
        ])


if __name__ == "__main__":
    unittest.main()
