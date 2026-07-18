from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import math
import socket
import subprocess
import time
from typing import Callable, Iterable, List, Optional, Sequence

from .target_parser import Target


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float


CommandRunner = Callable[[Sequence[str], float], CommandResult]
TcpConnector = Callable[[str, int, float], bool]


@dataclass
class NetworkDiscoveryConfig:
    arp_enabled: bool = True
    icmp_enabled: bool = True
    tcp_enabled: bool = True
    tcp_ports: Sequence[int] = (22, 80, 443)
    timeout_seconds: float = 1.0
    arp_private_only: bool = True


@dataclass(frozen=True)
class ProbeResult:
    target: Target
    method: str
    alive: bool
    latency_ms: Optional[float]
    details: Optional[str] = None


@dataclass
class NetworkDiscoveryReport:
    results: List[ProbeResult] = field(default_factory=list)
    alive_targets: List[Target] = field(default_factory=list)
    dead_targets: List[Target] = field(default_factory=list)


def _default_runner(command: Sequence[str], timeout: float) -> CommandResult:
    start = time.perf_counter()
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    duration_ms = (time.perf_counter() - start) * 1000
    return CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout.strip(),
        stderr=completed.stderr.strip(),
        duration_ms=duration_ms,
    )


def _default_tcp_connector(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _timeout_arg(timeout: float) -> int:
    return max(1, int(math.ceil(timeout)))


def arp_probe(
    target: Target,
    *,
    runner: CommandRunner,
    timeout_seconds: float,
) -> ProbeResult:
    if not isinstance(target.value, ipaddress.IPv4Address):
        return ProbeResult(target=target, method="arp", alive=False, latency_ms=None, details="not-ipv4")

    timeout_arg = _timeout_arg(timeout_seconds)
    command = ["arping", "-c", "1", "-w", str(timeout_arg), str(target.value)]
    result = runner(command, timeout_seconds + 1.0)
    return ProbeResult(
        target=target,
        method="arp",
        alive=result.returncode == 0,
        latency_ms=result.duration_ms,
        details=result.stdout or result.stderr or None,
    )


def icmp_probe(
    target: Target,
    *,
    runner: CommandRunner,
    timeout_seconds: float,
) -> ProbeResult:
    timeout_arg = _timeout_arg(timeout_seconds)
    command = ["ping", "-c", "1", "-W", str(timeout_arg), str(target.value)]
    result = runner(command, timeout_seconds + 1.0)
    return ProbeResult(
        target=target,
        method="icmp",
        alive=result.returncode == 0,
        latency_ms=result.duration_ms,
        details=result.stdout or result.stderr or None,
    )


def tcp_probe(
    target: Target,
    port: int,
    *,
    connector: TcpConnector,
    timeout_seconds: float,
) -> ProbeResult:
    start = time.perf_counter()
    alive = connector(str(target.value), port, timeout_seconds)
    latency_ms = (time.perf_counter() - start) * 1000
    return ProbeResult(
        target=target,
        method=f"tcp:{port}",
        alive=alive,
        latency_ms=latency_ms,
        details=None,
    )


def discover_targets(
    targets: Iterable[Target],
    *,
    config: Optional[NetworkDiscoveryConfig] = None,
    runner: Optional[CommandRunner] = None,
    tcp_connector: Optional[TcpConnector] = None,
) -> NetworkDiscoveryReport:
    config = config or NetworkDiscoveryConfig()
    runner = runner or _default_runner
    tcp_connector = tcp_connector or _default_tcp_connector

    report = NetworkDiscoveryReport()

    for target in targets:
        alive = False
        if config.arp_enabled and isinstance(target.value, ipaddress.IPv4Address):
            if not config.arp_private_only or target.value.is_private:
                arp_result = arp_probe(target, runner=runner, timeout_seconds=config.timeout_seconds)
                report.results.append(arp_result)
                alive = arp_result.alive

        if config.icmp_enabled and not alive:
            icmp_result = icmp_probe(target, runner=runner, timeout_seconds=config.timeout_seconds)
            report.results.append(icmp_result)
            alive = icmp_result.alive

        if config.tcp_enabled and not alive:
            for port in config.tcp_ports:
                tcp_result = tcp_probe(
                    target,
                    port,
                    connector=tcp_connector,
                    timeout_seconds=config.timeout_seconds,
                )
                report.results.append(tcp_result)
                if tcp_result.alive:
                    alive = True
                    break

        if alive:
            report.alive_targets.append(target)
        else:
            report.dead_targets.append(target)

    return report
