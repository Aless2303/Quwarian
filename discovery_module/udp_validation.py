from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .target_parser import Target
from .udp_scanner import UdpProbe, UdpProbeResult, UdpScanConfig, scan_udp_probes


@dataclass(frozen=True)
class UdpValidationResult:
    target: Target
    expected_ports: List[int]
    open_ports: List[int]
    no_response_ports: List[int]
    error_ports: List[int]
    allowed_no_response: List[int]

    @property
    def ok(self) -> bool:
        remaining_no_response = [
            port for port in self.no_response_ports if port not in self.allowed_no_response
        ]
        return not remaining_no_response and not self.error_ports


def _filter_probes(probes: Iterable[UdpProbe], expected_ports: Iterable[int]) -> List[UdpProbe]:
    expected = set(expected_ports)
    return [probe for probe in probes if probe.port in expected]


def _normalize_expected(
    expected_ports: Sequence[Union[int, Dict[str, Union[int, bool]]]]
) -> Tuple[List[int], List[int]]:
    ports: List[int] = []
    allow_no_response: List[int] = []

    for item in expected_ports:
        if isinstance(item, int):
            ports.append(item)
            continue
        if isinstance(item, dict) and "port" in item:
            port_value = int(item["port"])
            ports.append(port_value)
            if not item.get("require_response", True):
                allow_no_response.append(port_value)
            continue
        raise ValueError("Expected UDP ports must be integers or objects with 'port'.")

    return ports, allow_no_response


def validate_udp_target(
    ip: str,
    *,
    probes: Iterable[UdpProbe],
    allow_no_response: Optional[Iterable[int]] = None,
    config: Optional[UdpScanConfig] = None,
    sender=None,
) -> UdpValidationResult:
    target = Target(value=ipaddress.IPv4Address(ip), kind="ip", source=ip)
    report = scan_udp_probes(target, probes=probes, config=config, sender=sender)

    open_ports: List[int] = []
    no_response_ports: List[int] = []
    error_ports: List[int] = []

    for result in report.results:
        if result.status == "open":
            open_ports.append(result.probe.port)
        elif result.status in {"no_response", "open|filtered"}:
            no_response_ports.append(result.probe.port)
        else:
            error_ports.append(result.probe.port)

    return UdpValidationResult(
        target=target,
        expected_ports=sorted({result.probe.port for result in report.results}),
        open_ports=sorted(open_ports),
        no_response_ports=sorted(no_response_ports),
        error_ports=sorted(error_ports),
        allowed_no_response=sorted(set(allow_no_response or [])),
    )


def validate_expected_udp(
    expected_map: Dict[str, Sequence[Union[int, Dict[str, Union[int, bool]]]]],
    *,
    probes: Iterable[UdpProbe],
    config: Optional[UdpScanConfig] = None,
    sender=None,
) -> List[UdpValidationResult]:
    results: List[UdpValidationResult] = []
    for ip, expected_ports in expected_map.items():
        ports, allow_no_response = _normalize_expected(expected_ports)
        filtered = _filter_probes(probes, ports)
        if not filtered:
            continue
        results.append(
            validate_udp_target(
                ip,
                probes=filtered,
                allow_no_response=allow_no_response,
                config=config,
                sender=sender,
            )
        )
    return results
