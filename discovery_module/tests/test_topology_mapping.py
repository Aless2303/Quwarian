import unittest

from discovery_module.topology_mapping import (
    DependencyRule,
    TopologyHost,
    TopologyMappingConfig,
    TopologyPort,
    TopologyVpnResult,
    build_topology,
)


class TestTopologyMapping(unittest.TestCase):
    def test_build_topology_segments_and_edges(self) -> None:
        hosts = [
            TopologyHost(host_id="h1", ip_address="10.0.10.1", hostname="gw"),
            TopologyHost(host_id="h2", ip_address="10.0.10.10", hostname="web"),
            TopologyHost(host_id="h3", ip_address="10.0.10.20", hostname="db"),
            TopologyHost(host_id="h4", ip_address="10.1.30.1", hostname="crv"),
        ]
        ports_by_host = {
            "h1": [TopologyPort(protocol="tcp", port=500, status="open")],
            "h2": [TopologyPort(protocol="tcp", port=443, status="open")],
            "h3": [TopologyPort(protocol="tcp", port=5432, status="open")],
            "h4": [TopologyPort(protocol="tcp", port=443, status="open")],
        }
        config = TopologyMappingConfig(
            segment_prefixes=(24,),
            vpn_peer_map={"10.0.10.1": ["10.1.30.1"]},
            dependency_rules=(
                DependencyRule(
                    consumer_ports=(443,),
                    provider_ports=(5432,),
                    edge_type="web-db",
                ),
            ),
        )

        vpn_results = [
            TopologyVpnResult(host_id="h1", service="ike", protocol="udp", metadata={}),
            TopologyVpnResult(host_id="h4", service="ike", protocol="udp", metadata={}),
        ]
        report = build_topology(hosts, ports_by_host, vpn_results=vpn_results, config=config)

        self.assertEqual(len(report.segments), 2)
        self.assertEqual(len(report.nodes), 4)
        edge_types = {edge.edge_type for edge in report.edges}
        self.assertIn("vpn", edge_types)
        self.assertIn("web-db", edge_types)


if __name__ == "__main__":
    unittest.main()
