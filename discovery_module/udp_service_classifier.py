"""UDP service classifier -- Phase 2 of the two-phase UDP pipeline.

Takes a list of candidate UDP ports (open or open|filtered from
scan_udp_ports) and runs protocol-specific probes with first-match-wins
semantics: the first probe that elicits a valid response claims the port.

Probes included:
  dns (53), snmp (161), ntp (123), ike (500/4500), openvpn (1194),
  wireguard (51820), quic (443/8080/9443+), syslog (514), tftp (69),
  mdns (5353), dhcp (67), netbios-ns (137), rip (520).

All payload builders live in this file so there is zero coupling to
the existing udp_scanner.py, vpn_analysis.py, or quic_analysis.py
modules.  This avoids import cycles and makes testing trivial via the
injectable sender callable.
"""
from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .target_parser import Target


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------

UdpClassifierSender = Callable[[str, int, bytes, float], Optional[bytes]]


@dataclass(frozen=True)
class UdpServiceProbe:
    """A single protocol-recognition probe."""
    service: str
    default_ports: Tuple[int, ...]
    payloads: Sequence[bytes]
    validator: Optional[Callable[[bytes], bool]] = None


@dataclass(frozen=True)
class UdpClassifiedPort:
    """Result for a single classified port."""
    port: int
    service: str
    response_hex: Optional[str]


@dataclass
class UdpClassificationConfig:
    """Tuning knobs for the classifier."""
    timeout_seconds: float = 2.0
    retries: int = 2
    max_workers: int = 60
    exhaustive: bool = False


@dataclass
class UdpClassificationReport:
    """Classification results."""
    target: Target
    classified: List[UdpClassifiedPort] = field(default_factory=list)
    unclassified: List[int] = field(default_factory=list)
    service_map: Dict[str, List[int]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Payload builders
# ---------------------------------------------------------------------------

def _dns_query_payload() -> bytes:
    return (
        b"\x1a\x2b"
        b"\x01\x00"
        b"\x00\x01"
        b"\x00\x00"
        b"\x00\x00"
        b"\x00\x00"
        b"\x07example\x03com\x00"
        b"\x00\x01"
        b"\x00\x01"
    )


def _dns_validator(resp: bytes) -> bool:
    if len(resp) < 12:
        return False
    flags = struct.unpack("!H", resp[2:4])[0]
    return bool(flags & 0x8000)


def _snmp_get_payload() -> bytes:
    return bytes.fromhex(
        "30260201010406"
        "7075626c6963"
        "a0190204706b2f0b"
        "020100020100300b"
        "300906052b060102"
        "010500"
    )


def _snmp_validator(resp: bytes) -> bool:
    return len(resp) > 2 and resp[0] == 0x30


def _ntp_query_payload() -> bytes:
    pkt = bytearray(48)
    pkt[0] = 0x23
    return bytes(pkt)


def _ntp_validator(resp: bytes) -> bool:
    if len(resp) < 48:
        return False
    version = (resp[0] >> 3) & 0x07
    return version in (3, 4)


def _ikev2_sa_init_payload() -> bytes:
    spi = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    resp_spi = b"\x00" * 8
    header = (
        spi + resp_spi
        + b"\x22"
        + b"\x20"
        + b"\x22"
        + b"\x08"
        + b"\x00\x00\x00\x00"
        + b"\x00\x00\x00\x48"
    )
    sa = (
        b"\x00\x00\x00\x2c"
        b"\x01\x01\x00\x04\x00\x28\x00\x00"
        b"\x01\x00\x00\x08\x00\x0c\x00\x00"
        b"\x02\x00\x00\x08\x00\x02\x00\x00"
        b"\x03\x00\x00\x08\x00\x02\x00\x00"
        b"\x04\x00\x00\x08\x00\x02\x00\x00"
    )
    return header + sa


def _ike_validator(resp: bytes) -> bool:
    if len(resp) < 28:
        return False
    major = (resp[17] >> 4) & 0x0F
    return major in (1, 2)


def _openvpn_reset_payloads() -> List[bytes]:
    return [
        b"\x38\x00\x00\x00\x00\x00\x00\x00",
        b"\x40\x00\x00\x00\x00\x00\x00\x00",
    ]


def _openvpn_validator(resp: bytes) -> bool:
    if len(resp) < 2:
        return False
    op = resp[0] >> 3
    return op in (4, 5, 8, 9, 10)


def _wireguard_payload() -> bytes:
    pkt = bytearray(148)
    pkt[0] = 0x01
    return bytes(pkt)


def _wireguard_validator(resp: bytes) -> bool:
    if len(resp) < 12:
        return False
    return resp[0] == 0x02


def _quic_vn_trigger(min_size: int = 1200) -> bytes:
    dcid = os.urandom(8)
    scid = os.urandom(8)
    hdr = bytearray()
    hdr.append(0xC0)
    hdr += struct.pack(">I", 0x0A0A0A0A)
    hdr.append(len(dcid))
    hdr += dcid
    hdr.append(len(scid))
    hdr += scid
    payload = bytes(hdr)
    if min_size > len(payload):
        payload += b"\x00" * (min_size - len(payload))
    return payload


def _quic_validator(resp: bytes) -> bool:
    if len(resp) < 7:
        return False
    if (resp[0] & 0x80) == 0:
        return False
    version = struct.unpack(">I", resp[1:5])[0]
    return version == 0


def _syslog_payload() -> bytes:
    return b"<14>1 2024-01-01T00:00:00Z test quwarian - - - test\n"


def _tftp_rrq_payload() -> bytes:
    return b"\x00\x01" + b"quwarian_probe\x00" + b"octet\x00"


def _tftp_validator(resp: bytes) -> bool:
    if len(resp) < 4:
        return False
    opcode = struct.unpack("!H", resp[0:2])[0]
    return opcode in (3, 4, 5, 6)


def _mdns_query_payload() -> bytes:
    return (
        b"\x00\x00"
        b"\x00\x00"
        b"\x00\x01"
        b"\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
        b"\x00\x0c"
        b"\x00\x01"
    )


def _netbios_ns_query_payload() -> bytes:
    return (
        b"\xab\xcd"
        b"\x00\x00"
        b"\x00\x01"
        b"\x00\x00\x00\x00\x00\x00"
        b"\x20"
        + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        + b"\x00"
        b"\x00\x21"
        b"\x00\x01"
    )


def _netbios_validator(resp: bytes) -> bool:
    return len(resp) >= 12


def _dhcp_discover_payload() -> bytes:
    pkt = bytearray(244)
    pkt[0] = 0x01
    pkt[1] = 0x01
    pkt[2] = 0x06
    pkt[3] = 0x00
    pkt[4:8] = b"\xab\xcd\xef\x01"
    pkt[236:240] = b"\x63\x82\x53\x63"
    pkt[240] = 53
    pkt[241] = 1
    pkt[242] = 1
    pkt[243] = 255
    return bytes(pkt)


def _dhcp_validator(resp: bytes) -> bool:
    if len(resp) < 240:
        return False
    return resp[0] == 0x02 and resp[236:240] == b"\x63\x82\x53\x63"


def _rip_request_payload() -> bytes:
    return (
        b"\x01"
        b"\x02"
        b"\x00\x00"
        b"\x00\x02"
        b"\x00\x00"
        b"\x00\x00\x00\x00"
        b"\x00\x00\x00\x00"
        b"\x00\x00\x00\x00"
        b"\x00\x00\x00\x10"
    )


def _rip_validator(resp: bytes) -> bool:
    if len(resp) < 4:
        return False
    return resp[0] == 0x02 and resp[1] in (1, 2)


# ---------------------------------------------------------------------------
# Probe registry
# ---------------------------------------------------------------------------

def _build_probe_registry() -> List[UdpServiceProbe]:
    """Return the ordered list of UDP service probes (priority order)."""
    return [
        UdpServiceProbe(
            service="dns",
            default_ports=(53,),
            payloads=[_dns_query_payload()],
            validator=_dns_validator,
        ),
        UdpServiceProbe(
            service="snmp",
            default_ports=(161, 162),
            payloads=[_snmp_get_payload()],
            validator=_snmp_validator,
        ),
        UdpServiceProbe(
            service="ntp",
            default_ports=(123,),
            payloads=[_ntp_query_payload()],
            validator=_ntp_validator,
        ),
        UdpServiceProbe(
            service="ike",
            default_ports=(500, 4500),
            payloads=[_ikev2_sa_init_payload()],
            validator=_ike_validator,
        ),
        UdpServiceProbe(
            service="openvpn",
            default_ports=(1194,),
            payloads=_openvpn_reset_payloads(),
            validator=_openvpn_validator,
        ),
        UdpServiceProbe(
            service="wireguard",
            default_ports=(51820,),
            payloads=[_wireguard_payload()],
            validator=_wireguard_validator,
        ),
        UdpServiceProbe(
            service="quic",
            default_ports=(443, 8080, 8443, 9443),
            payloads=[_quic_vn_trigger()],
            validator=_quic_validator,
        ),
        UdpServiceProbe(
            service="syslog",
            default_ports=(514,),
            payloads=[_syslog_payload()],
            validator=None,
        ),
        UdpServiceProbe(
            service="tftp",
            default_ports=(69,),
            payloads=[_tftp_rrq_payload()],
            validator=_tftp_validator,
        ),
        UdpServiceProbe(
            service="mdns",
            default_ports=(5353,),
            payloads=[_mdns_query_payload()],
            validator=_dns_validator,
        ),
        UdpServiceProbe(
            service="netbios-ns",
            default_ports=(137,),
            payloads=[_netbios_ns_query_payload()],
            validator=_netbios_validator,
        ),
        UdpServiceProbe(
            service="dhcp",
            default_ports=(67,),
            payloads=[_dhcp_discover_payload()],
            validator=_dhcp_validator,
        ),
        UdpServiceProbe(
            service="rip",
            default_ports=(520,),
            payloads=[_rip_request_payload()],
            validator=_rip_validator,
        ),
    ]


UDP_SERVICE_PROBES: List[UdpServiceProbe] = _build_probe_registry()


# ---------------------------------------------------------------------------
# Sender (injectable for tests)
# ---------------------------------------------------------------------------

def _default_classifier_sender(
    host: str, port: int, payload: bytes, timeout: float,
) -> Optional[bytes]:
    """Send a UDP payload and return the response, or None on timeout."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (host, port))
        data = sock.recv(4096)
        return data
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Core classification logic
# ---------------------------------------------------------------------------

def classify_udp_services(
    target: Target,
    candidate_ports: Iterable[int],
    *,
    config: Optional[UdpClassificationConfig] = None,
    sender: Optional[UdpClassifierSender] = None,
    probes: Optional[List[UdpServiceProbe]] = None,
    on_progress: Optional[Callable] = None,
) -> UdpClassificationReport:
    """Classify candidate UDP ports by sending protocol probes.

    For each candidate port the probes list is tried in order.  The
    first probe whose payload elicits a response that passes the
    optional validator wins.  Ports with no match end up in
    report.unclassified.
    """
    config = config or UdpClassificationConfig()
    sender = sender or _default_classifier_sender
    probes = probes if probes is not None else list(UDP_SERVICE_PROBES)

    ports_list = sorted(set(candidate_ports))
    if not ports_list:
        return UdpClassificationReport(target=target)

    # Build a lookup: port -> list of probes to attempt.
    port_probes: Dict[int, List[UdpServiceProbe]] = {}

    for port in ports_list:
        if config.exhaustive:
            port_probes[port] = list(probes)
        else:
            matched: List[UdpServiceProbe] = []
            seen_services: Set[str] = set()
            for probe in probes:
                if port in probe.default_ports:
                    matched.append(probe)
                    seen_services.add(probe.service)
            # Add any-port probes for protocols with very distinctive
            # responses that are safe to try on any port.
            _ANY_PORT_SERVICES = {"dns", "snmp", "ntp", "ike", "quic"}
            for probe in probes:
                if probe.service in _ANY_PORT_SERVICES and probe.service not in seen_services:
                    matched.append(probe)
                    seen_services.add(probe.service)
            port_probes[port] = matched

    report = UdpClassificationReport(target=target)
    host = str(target.value)
    completed = 0
    total = len(ports_list)

    def _classify_one(port: int) -> Optional[UdpClassifiedPort]:
        """Try all assigned probes on port.  First match wins."""
        for probe in port_probes.get(port, []):
            for payload in probe.payloads:
                for _attempt in range(max(1, config.retries)):
                    resp = sender(host, port, payload, config.timeout_seconds)
                    if resp is not None:
                        if probe.validator is None or probe.validator(resp):
                            return UdpClassifiedPort(
                                port=port,
                                service=probe.service,
                                response_hex=resp.hex() if resp else None,
                            )
                        break
        return None

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(_classify_one, p): p for p in ports_list
        }
        for future in as_completed(future_map):
            port = future_map[future]
            try:
                result = future.result()
            except Exception:
                result = None

            if result is not None:
                report.classified.append(result)
                report.service_map.setdefault(result.service, []).append(result.port)
            else:
                report.unclassified.append(port)

            completed += 1
            if on_progress and completed % 100 == 0:
                on_progress(f"udp-classify {completed}/{total}")

    # Sort for deterministic output
    report.classified.sort(key=lambda c: c.port)
    report.unclassified.sort()
    for svc_ports in report.service_map.values():
        svc_ports.sort()

    return report
