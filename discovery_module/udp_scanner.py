from __future__ import annotations

from dataclasses import dataclass
import select
import socket
import struct
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .target_parser import Target


UdpSender = Callable[[str, int, bytes, float], Optional[bytes]]


@dataclass(frozen=True)
class UdpProbe:
    name: str
    port: int
    payloads: Sequence[bytes]


@dataclass
class UdpScanConfig:
    timeout_seconds: float = 1.0
    retries: int = 2
    assume_open_on_no_response: bool = True
    aggressive_mode: bool = False
    max_timeout_seconds: float = 4.0
    retry_backoff: float = 1.5


@dataclass(frozen=True)
class UdpProbeResult:
    target: Target
    probe: UdpProbe
    status: str
    response_bytes: Optional[bytes]
    error: Optional[str] = None


@dataclass
class UdpScanReport:
    target: Target
    results: List[UdpProbeResult]


def _default_udp_sender(host: str, port: int, payload: bytes, timeout: float) -> Optional[bytes]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.send(payload)
        data = sock.recv(4096)
        return data
    except socket.timeout:
        return None
    finally:
        sock.close()


def _parse_icmp_unreachable(packet: bytes, target_ip: str, target_port: int) -> bool:
    if len(packet) < 28:
        return False
    ip_header_len = (packet[0] & 0x0F) * 4
    if len(packet) < ip_header_len + 8:
        return False
    icmp_type = packet[ip_header_len]
    icmp_code = packet[ip_header_len + 1]
    if icmp_type != 3 or icmp_code != 3:
        return False
    inner_offset = ip_header_len + 8
    if len(packet) < inner_offset + 20:
        return False
    inner_ip_header_len = (packet[inner_offset] & 0x0F) * 4
    if len(packet) < inner_offset + inner_ip_header_len + 8:
        return False
    inner_protocol = packet[inner_offset + 9]
    if inner_protocol != socket.IPPROTO_UDP:
        return False
    inner_dst_ip = socket.inet_ntoa(packet[inner_offset + 16: inner_offset + 20])
    if inner_dst_ip != target_ip:
        return False
    udp_header_offset = inner_offset + inner_ip_header_len
    inner_dst_port = struct.unpack("!H", packet[udp_header_offset + 2: udp_header_offset + 4])[0]
    return inner_dst_port == target_port


def _aggressive_udp_exchange(
    host: str,
    port: int,
    payload: bytes,
    timeout: float,
    icmp_socket: socket.socket,
) -> Tuple[str, Optional[bytes]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.send(payload)
        ready, _, _ = select.select([sock, icmp_socket], [], [], timeout)
        if not ready:
            return ("open|filtered", None)
        if sock in ready:
            data = sock.recv(4096)
            return ("open", data)
        if icmp_socket in ready:
            packet = icmp_socket.recv(4096)
            if _parse_icmp_unreachable(packet, host, port):
                return ("closed", None)
        return ("open|filtered", None)
    finally:
        sock.close()


def _dns_query_payload() -> bytes:
    return (
        b"\x1a\x2b"  # transaction ID
        b"\x01\x00"  # flags: standard query
        b"\x00\x01"  # QDCOUNT
        b"\x00\x00"  # ANCOUNT
        b"\x00\x00"  # NSCOUNT
        b"\x00\x00"  # ARCOUNT
        b"\x07example\x03com\x00"  # QNAME
        b"\x00\x01"  # QTYPE A
        b"\x00\x01"  # QCLASS IN
    )


def _snmp_get_payload() -> bytes:
    return bytes.fromhex(
        "30 26 02 01 01 04 06 70 75 62 6c 69 63 a0 19 02 04 70 6b 2f 0b "
        "02 01 00 02 01 00 30 0b 30 09 06 05 2b 06 01 02 01 05 00"
    )


def _ikev2_sa_init_payload() -> bytes:
    initiator_spi = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    responder_spi = b"\x00" * 8
    next_payload = b"\x22"  # SA
    version = b"\x20"  # IKEv2
    exchange_type = b"\x22"  # IKE_SA_INIT
    flags = b"\x08"  # initiator
    message_id = b"\x00\x00\x00\x00"
    length = b"\x00\x00\x00\x48"
    header = (
        initiator_spi
        + responder_spi
        + next_payload
        + version
        + exchange_type
        + flags
        + message_id
        + length
    )

    sa_header = b"\x00\x00\x00\x2c"
    proposal_header = b"\x01\x01\x00\x04\x00\x28\x00\x00"
    transforms = (
        b"\x01\x00\x00\x08\x00\x0c\x00\x00"  # ENCR AES-CBC
        b"\x02\x00\x00\x08\x00\x02\x00\x00"  # PRF HMAC-SHA1
        b"\x03\x00\x00\x08\x00\x02\x00\x00"  # INTEG HMAC-SHA1-96
        b"\x04\x00\x00\x08\x00\x02\x00\x00"  # DH Group 2
    )

    return header + sa_header + proposal_header + transforms


def _ikev1_sa_init_payload() -> bytes:
    initiator_spi = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    responder_spi = b"\x00" * 8
    next_payload = b"\x01"  # SA
    version = b"\x10"  # IKEv1
    exchange_type = b"\x02"  # Identity protection
    flags = b"\x08"  # initiator
    message_id = b"\x00\x00\x00\x00"
    length = b"\x00\x00\x00\x44"
    header = (
        initiator_spi
        + responder_spi
        + next_payload
        + version
        + exchange_type
        + flags
        + message_id
        + length
    )
    sa_payload = (
        b"\x00\x00\x00\x2c"  # SA payload length
        b"\x00\x00\x00\x01"  # DOI/IPsec
        b"\x00\x00\x00\x01"  # Situation
        b"\x0b\x00\x00\x14"  # Proposal payload header
        b"\x01\x00\x00\x01"  # Proposal #1
        b"\x00\x00\x00\x0c"  # Transform header
        b"\x01\x00\x00\x05"  # ENCR AES-CBC
        b"\x00\x00\x00\x08"  # Transform header
        b"\x02\x00\x00\x02"  # HASH SHA1
    )
    return header + sa_payload


def _openvpn_reset_payloads() -> Sequence[bytes]:
    return (
        b"\x38\x00\x00\x00\x00\x00\x00\x00",
        b"\x40\x00\x00\x00\x00\x00\x00\x00",
    )


def default_udp_probes() -> List[UdpProbe]:
    return [
        UdpProbe(name="dns", port=53, payloads=[_dns_query_payload()]),
        UdpProbe(name="snmp", port=161, payloads=[_snmp_get_payload()]),
        UdpProbe(name="ike", port=500, payloads=[_ikev2_sa_init_payload(), _ikev1_sa_init_payload()]),
        UdpProbe(
            name="openvpn",
            port=1194,
            payloads=[*_openvpn_reset_payloads(), b"\x00"],
        ),
    ]


def scan_udp_probes(
    target: Target,
    *,
    probes: Optional[Iterable[UdpProbe]] = None,
    config: Optional[UdpScanConfig] = None,
    sender: Optional[UdpSender] = None,
) -> UdpScanReport:
    config = config or UdpScanConfig()
    sender = sender or _default_udp_sender
    probes = list(probes or default_udp_probes())

    icmp_socket: Optional[socket.socket] = None
    if config.aggressive_mode and sender is _default_udp_sender:
        try:
            icmp_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            icmp_socket.setblocking(False)
        except PermissionError:
            icmp_socket = None

    results: List[UdpProbeResult] = []
    for probe in probes:
        response: Optional[bytes] = None
        error: Optional[str] = None
        status = "open|filtered"

        for payload in probe.payloads:
            for attempt in range(max(1, config.retries)):
                timeout = min(
                    config.timeout_seconds * (config.retry_backoff ** attempt),
                    config.max_timeout_seconds,
                )
                try:
                    if icmp_socket is not None:
                        status, response = _aggressive_udp_exchange(
                            str(target.value),
                            probe.port,
                            payload,
                            timeout,
                            icmp_socket,
                        )
                    else:
                        response = sender(str(target.value), probe.port, payload, timeout)
                except ConnectionRefusedError:
                    status = "closed"
                    response = None
                    break
                except Exception as exc:  # pragma: no cover - safety net
                    error = str(exc)
                    status = "error"
                    response = None
                    break
                if response:
                    status = "open"
                    break
            if status in {"open", "error", "closed"}:
                break

        if status == "open|filtered" and not config.assume_open_on_no_response:
            status = "no_response"


        results.append(
            UdpProbeResult(
                target=target,
                probe=probe,
                status=status,
                response_bytes=response,
                error=error,
            )
        )

    if icmp_socket:
        icmp_socket.close()

    return UdpScanReport(target=target, results=results)
