from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .target_parser import Target


@dataclass(frozen=True)
class TopologyHost:
    host_id: str
    ip_address: str
    hostname: Optional[str]


@dataclass(frozen=True)
class TopologyPort:
    protocol: str
    port: int
    status: str


@dataclass(frozen=True)
class TopologyVpnResult:
    host_id: str
    service: str
    protocol: str
    metadata: Dict[str, object]


@dataclass(frozen=True)
class DependencyRule:
    consumer_ports: Tuple[int, ...]
    provider_ports: Tuple[int, ...]
    edge_type: str


@dataclass
class TopologyMappingConfig:
    segment_prefixes: Tuple[int, ...] = (24,)
    min_segment_size: int = 1
    vpn_peer_map: Dict[str, List[str]] = field(default_factory=dict)
    auto_vpn_edges: bool = True
    dependency_rules: Tuple[DependencyRule, ...] = (
        DependencyRule(
            consumer_ports=(80, 443, 8080, 8443, 9443),
            provider_ports=(5432, 3306, 1433, 27017, 6379),
            edge_type="web-db",
        ),
        DependencyRule(
            consumer_ports=(25, 587, 465, 110, 143, 993, 995),
            provider_ports=(389, 636),
            edge_type="mail-identity",
        ),
        DependencyRule(
            consumer_ports=(8080, 8443, 9443, 10443, 11443, 12443),
            provider_ports=(5432, 3306, 1433, 27017, 6379),
            edge_type="app-db",
        ),
        DependencyRule(
            consumer_ports=(80, 443, 8080, 8443, 9443),
            provider_ports=(389, 636),
            edge_type="web-identity",
        ),
    )


@dataclass(frozen=True)
class TopologySegment:
    segment_id: str
    cidr: str
    host_count: int
    metadata: Dict[str, object]


@dataclass(frozen=True)
class TopologyNode:
    node_id: str
    host_id: str
    ip_address: str
    hostname: Optional[str]
    segment_id: str
    roles: List[str]
    metadata: Dict[str, object]


@dataclass(frozen=True)
class TopologyEdge:
    edge_id: str
    from_node_id: str
    to_node_id: str
    edge_type: str
    metadata: Dict[str, object]


@dataclass
class TopologyReport:
    segments: List[TopologySegment] = field(default_factory=list)
    nodes: List[TopologyNode] = field(default_factory=list)
    edges: List[TopologyEdge] = field(default_factory=list)

    def as_graph(self) -> Dict[str, object]:
        def _serialize(obj: object) -> object:
            if isinstance(obj, dict):
                return {key: _serialize(value) for key, value in obj.items()}
            if isinstance(obj, list):
                return [_serialize(value) for value in obj]
            if isinstance(obj, tuple):
                return [_serialize(value) for value in obj]
            if isinstance(obj, (str, int, float, bool)) or obj is None:
                return obj
            return str(obj)

        return {
            "segments": [_serialize(segment.__dict__) for segment in self.segments],
            "nodes": [_serialize(node.__dict__) for node in self.nodes],
            "edges": [_serialize(edge.__dict__) for edge in self.edges],
        }

    def to_cytoscape(self) -> Dict[str, object]:
        nodes = [
            {
                "data": {
                    "id": node.node_id,
                    "label": node.ip_address,
                    "segment": node.segment_id,
                    "roles": node.roles,
                }
            }
            for node in self.nodes
        ]
        edges = [
            {
                "data": {
                    "id": edge.edge_id,
                    "source": edge.from_node_id,
                    "target": edge.to_node_id,
                    "type": edge.edge_type,
                }
            }
            for edge in self.edges
        ]
        return {"elements": {"nodes": nodes, "edges": edges}}

    def to_vis(self) -> Dict[str, object]:
        nodes = [
            {
                "id": node.node_id,
                "label": node.ip_address,
                "group": node.segment_id,
                "title": ",".join(node.roles),
            }
            for node in self.nodes
        ]
        edges = [
            {
                "id": edge.edge_id,
                "from": edge.from_node_id,
                "to": edge.to_node_id,
                "label": edge.edge_type,
            }
            for edge in self.edges
        ]
        return {"nodes": nodes, "edges": edges}


def _segment_for_ip(ip: str, prefixes: Sequence[int]) -> ipaddress.IPv4Network:
    address = ipaddress.ip_address(ip)
    for prefix in prefixes:
        return ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    return ipaddress.ip_network(f"{address}/24", strict=False)


def _classify_roles(ip: str, ports: Sequence[TopologyPort]) -> List[str]:
    roles: List[str] = []
    port_set = {port.port for port in ports if port.protocol == "tcp"}

    if port_set.intersection({500, 4500, 1194, 51820}):
        roles.append("vpn_gateway")
    if port_set.intersection({5432, 3306, 1433, 27017, 6379}):
        roles.append("db_server")
    if port_set.intersection({389, 636}):
        roles.append("identity_hub")
    if port_set.intersection({80, 443, 8080, 8443, 9443, 10443, 11443, 12443}):
        roles.append("web_server")
    if port_set.intersection({25, 587, 465, 110, 143, 993, 995}):
        roles.append("mail_server")

    last_octet = int(ip.split(".")[-1])
    if last_octet in {1, 252, 254} and "vpn_gateway" not in roles:
        roles.append("gateway")

    return roles or ["host"]


def build_topology(
    hosts: Iterable[TopologyHost],
    ports_by_host: Dict[str, List[TopologyPort]],
    vpn_results: Iterable[TopologyVpnResult],
    *,
    config: Optional[TopologyMappingConfig] = None,
) -> TopologyReport:
    config = config or TopologyMappingConfig()
    report = TopologyReport()

    segments: Dict[str, List[TopologyHost]] = {}
    for host in hosts:
        segment = _segment_for_ip(host.ip_address, config.segment_prefixes)
        segments.setdefault(str(segment), []).append(host)

    segment_id_map: Dict[str, str] = {}
    for idx, (cidr, segment_hosts) in enumerate(segments.items(), start=1):
        segment_id = f"seg-{idx}"
        segment_id_map[cidr] = segment_id
        report.segments.append(
            TopologySegment(
                segment_id=segment_id,
                cidr=cidr,
                host_count=len(segment_hosts),
                metadata={},
            )
        )

    node_map: Dict[str, TopologyNode] = {}
    for host in hosts:
        cidr = str(_segment_for_ip(host.ip_address, config.segment_prefixes))
        segment_id = segment_id_map[cidr]
        ports = ports_by_host.get(host.host_id, [])
        roles = _classify_roles(host.ip_address, ports)
        node = TopologyNode(
            node_id=f"node-{host.host_id}",
            host_id=host.host_id,
            ip_address=host.ip_address,
            hostname=host.hostname,
            segment_id=segment_id,
            roles=roles,
            metadata={"ports": [port.port for port in ports]},
        )
        node_map[host.host_id] = node
        report.nodes.append(node)

    edges: List[TopologyEdge] = []

    # VPN edges from peer map
    for host in hosts:
        peers = config.vpn_peer_map.get(host.ip_address, [])
        for peer_ip in peers:
            peer = next((h for h in hosts if h.ip_address == peer_ip), None)
            if not peer:
                continue
            edges.append(
                TopologyEdge(
                    edge_id=f"vpn-{host.host_id}-{peer.host_id}",
                    from_node_id=node_map[host.host_id].node_id,
                    to_node_id=node_map[peer.host_id].node_id,
                    edge_type="vpn",
                    metadata={},
                )
            )

    # Auto VPN edges based on detected VPN services
    if config.auto_vpn_edges:
        vpn_hosts = {result.host_id for result in vpn_results}
        vpn_nodes = [node_map[host.host_id] for host in hosts if host.host_id in vpn_hosts]
        for idx, node in enumerate(vpn_nodes):
            for peer in vpn_nodes[idx + 1:]:
                if node.segment_id == peer.segment_id:
                    continue
                edge_id = f"vpn-auto-{node.host_id}-{peer.host_id}"
                edges.append(
                    TopologyEdge(
                        edge_id=edge_id,
                        from_node_id=node.node_id,
                        to_node_id=peer.node_id,
                        edge_type="vpn",
                        metadata={"source": "auto"},
                    )
                )

    # Dependency edges based on heuristics
    host_ports = {host.host_id: {port.port for port in ports_by_host.get(host.host_id, [])} for host in hosts}
    for rule in config.dependency_rules:
        providers = [
            host for host in hosts if host_ports.get(host.host_id, set()).intersection(rule.provider_ports)
        ]
        consumers = [
            host for host in hosts if host_ports.get(host.host_id, set()).intersection(rule.consumer_ports)
        ]
        for consumer in consumers:
            for provider in providers:
                if consumer.host_id == provider.host_id:
                    continue
                if node_map[consumer.host_id].segment_id != node_map[provider.host_id].segment_id:
                    continue
                edge_id = f"{rule.edge_type}-{consumer.host_id}-{provider.host_id}"
                edges.append(
                    TopologyEdge(
                        edge_id=edge_id,
                        from_node_id=node_map[consumer.host_id].node_id,
                        to_node_id=node_map[provider.host_id].node_id,
                        edge_type=rule.edge_type,
                        metadata={},
                    )
                )

    report.edges.extend(edges)
    return report
