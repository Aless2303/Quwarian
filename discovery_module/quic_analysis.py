from __future__ import annotations

from dataclasses import dataclass, field
import binascii
import os
import socket
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional

from .target_parser import Target


QuicProbe = Callable[[str, int, "QuicAnalysisConfig"], "QuicProbeResult"]


@dataclass
class QuicAnalysisConfig:
    timeout_seconds: float = 2.0
    retries: int = 1
    max_workers: int = 20
    min_datagram_size: int = 1200


@dataclass(frozen=True)
class QuicProbeResult:
    success: bool
    versions: List[str]
    response_hex: Optional[str]
    error: Optional[str]


@dataclass(frozen=True)
class QuicAnalysisResult:
    target: Target
    port: int
    success: bool
    versions: List[str]
    response_hex: Optional[str]
    error: Optional[str]


@dataclass
class QuicAnalysisReport:
    target: Target
    results: List[QuicAnalysisResult] = field(default_factory=list)


def _hex(data: bytes) -> str:
    return binascii.hexlify(data).decode("ascii")


def _build_version_negotiation_trigger(version: int, min_size: int) -> bytes:
    dcid = os.urandom(8)
    scid = os.urandom(8)
    header = bytearray()
    header.append(0xC0)
    header += struct.pack(">I", version)
    header.append(len(dcid))
    header += dcid
    header.append(len(scid))
    header += scid
    payload = bytes(header)
    if min_size > len(payload):
        payload = payload + b"\x00" * (min_size - len(payload))
    return payload


def _parse_quic_versions(packet: bytes) -> List[str]:
    if len(packet) < 7:
        return []
    first = packet[0]
    if (first & 0x80) == 0:
        return []
    version = struct.unpack(">I", packet[1:5])[0]
    offset = 5
    if offset >= len(packet):
        return []
    dcid_len = packet[offset]
    offset += 1 + dcid_len
    if offset >= len(packet):
        return []
    scid_len = packet[offset]
    offset += 1 + scid_len
    if offset > len(packet):
        return []
    versions: List[str] = []
    if version == 0:
        while offset + 4 <= len(packet):
            ver = struct.unpack(">I", packet[offset: offset + 4])[0]
            versions.append(f"0x{ver:08x}")
            offset += 4
    else:
        versions.append(f"0x{version:08x}")
    return versions


def _udp_exchange(host: str, port: int, payload: bytes, timeout: float) -> Optional[bytes]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (host, port))
        return sock.recv(4096)
    except socket.timeout:
        return None
    finally:
        sock.close()


def _default_quic_probe(host: str, port: int, config: QuicAnalysisConfig) -> QuicProbeResult:
    versions_to_try = [0x0A0A0A0A, 0x1A2A3A4A]
    response: Optional[bytes] = None
    for version in versions_to_try:
        payload = _build_version_negotiation_trigger(version, config.min_datagram_size)
        for _ in range(max(1, config.retries)):
            response = _udp_exchange(host, port, payload, config.timeout_seconds)
            if response:
                break
        if response:
            break
    if not response:
        return QuicProbeResult(
            success=False,
            versions=[],
            response_hex=None,
            error="no_response",
        )
    versions = _parse_quic_versions(response)
    if not versions:
        return QuicProbeResult(
            success=False,
            versions=[],
            response_hex=_hex(response),
            error="non_quic_response",
        )
    return QuicProbeResult(
        success=True,
        versions=versions,
        response_hex=_hex(response),
        error=None,
    )


def analyze_quic_services(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[QuicAnalysisConfig] = None,
    probe: Optional[QuicProbe] = None,
) -> QuicAnalysisReport:
    config = config or QuicAnalysisConfig()
    probe = probe or _default_quic_probe

    ports_list = list(ports)
    report = QuicAnalysisReport(target=target)
    if not ports_list:
        return report

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(probe, str(target.value), port, config): port
            for port in ports_list
        }
        for future in as_completed(future_map):
            port = future_map[future]
            try:
                result = future.result()
            except Exception as exc:
                result = QuicProbeResult(
                    success=False,
                    versions=[],
                    response_hex=None,
                    error=str(exc),
                )
            report.results.append(
                QuicAnalysisResult(
                    target=target,
                    port=port,
                    success=result.success,
                    versions=result.versions,
                    response_hex=result.response_hex,
                    error=result.error,
                )
            )
    return report
