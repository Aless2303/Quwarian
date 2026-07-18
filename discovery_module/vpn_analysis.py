from __future__ import annotations

from dataclasses import dataclass, field
import binascii
import hashlib
import logging
import os
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports
from .target_parser import Target

log = logging.getLogger(__name__)


VpnService = str
VpnProtocol = str
VpnProbe = Callable[[str, int, "VpnAnalysisConfig", VpnService, VpnProtocol], "VpnProbeResult"]

DEFAULT_VPN_PORTS: Dict[Tuple[VpnProtocol, int], VpnService] = {
    ("udp", 500): "ike",
    ("udp", 4500): "ike-natt",
    ("udp", 1194): "openvpn",
    ("tcp", 443): "openvpn-tcp",
    ("udp", 51820): "wireguard",
}


@dataclass
class VpnAnalysisConfig:
    timeout_seconds: float = 3.0
    udp_retries: int = 1
    max_workers: int = 30
    tcp_ports: Sequence[int] = (443,)
    udp_ports: Sequence[int] = (500, 4500, 1194, 51820)
    service_ports: Optional[Dict[Tuple[VpnProtocol, int], VpnService]] = None
    require_response: bool = False
    enumerate_suites: bool = True
    max_ike_iterations: int = 20


@dataclass(frozen=True)
class VpnProbeResult:
    success: bool
    response_hex: Optional[str]
    metadata: Dict[str, str]
    error: Optional[str]


@dataclass(frozen=True)
class VpnAnalysisResult:
    target: Target
    protocol: VpnProtocol
    port: int
    service: VpnService
    success: bool
    response_hex: Optional[str]
    metadata: Dict[str, str]
    error: Optional[str]


@dataclass
class VpnAnalysisReport:
    target: Target
    results: List[VpnAnalysisResult] = field(default_factory=list)


def _hex(data: bytes) -> str:
    return binascii.hexlify(data).decode("ascii")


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


def _tcp_exchange(host: str, port: int, payload: bytes, timeout: float) -> Optional[bytes]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    sock.settimeout(timeout)
    try:
        if payload:
            sock.sendall(payload)
        return sock.recv(4096)
    except socket.timeout:
        return None
    finally:
        sock.close()


def _openvpn_tcp_reset_probe(host: str, port: int, timeout: float) -> Optional[bytes]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    sock.settimeout(timeout)
    try:
        for payload in _openvpn_reset_payloads():
            frame = struct.pack(">H", len(payload)) + payload
            sock.sendall(frame)
            try:
                header = sock.recv(2)
            except socket.timeout:
                continue
            if len(header) < 2:
                continue
            length = struct.unpack(">H", header)[0]
            if length == 0:
                continue
            response = sock.recv(min(4096, length))
            if response and _is_openvpn_response(response):
                return response
        return None
    finally:
        sock.close()



def _ikev2_transform(
    transform_type: int,
    transform_id: int,
    *,
    last: bool,
    key_length: Optional[int] = None,
) -> bytes:
    """Encode one IKEv2 Transform sub-structure (RFC 7296 §3.3.2)."""
    next_payload = 0x00 if last else 0x03
    body = struct.pack(">BBH", transform_type, 0x00, transform_id)
    if key_length is not None:
        # Attribute: type=14 (Key Length), AF=1 (TV format)
        body += struct.pack(">HH", 0x800E, key_length)
    length = 4 + len(body)  # generic header (4) + body
    header = struct.pack(">BBH", next_payload, 0x00, length)
    return header + body


def _ikev2_sa_payload(transforms: Sequence[Tuple[int, ...]]) -> bytes:
    """Build an IKEv2 SA payload.  Each transform is (type, id) or (type, id, key_length)."""
    transform_bytes = []
    for idx, t in enumerate(transforms):
        t_type, t_id = t[0], t[1]
        kl = t[2] if len(t) > 2 else None
        transform_bytes.append(_ikev2_transform(t_type, t_id, last=(idx == len(transforms) - 1), key_length=kl))
    transforms_blob = b"".join(transform_bytes)
    proposal_length = 8 + len(transforms_blob)
    proposal_header = struct.pack(">BBHBBBB", 0x00, 0x00, proposal_length, 0x01, 0x01, 0x00, len(transforms))
    sa_payload_length = 4 + proposal_length
    sa_header = struct.pack(">BBH", 0x00, 0x00, sa_payload_length)
    return sa_header + proposal_header + transforms_blob


def _ikev2_ke_payload(dh_group: int) -> bytes:
    """Build a minimal IKEv2 Key Exchange payload (RFC 7296 §3.4)."""
    # 256 bytes of zeros as the public value (sufficient to not get INVALID_SYNTAX)
    ke_data = struct.pack(">HH", dh_group, 0) + (b"\x00" * 256)
    length = 4 + len(ke_data)
    header = struct.pack(">BBH", 0x00, 0x00, length)
    return header + ke_data


def _ikev2_nonce_payload() -> bytes:
    """Build a minimal IKEv2 Nonce payload (RFC 7296 §3.9)."""
    nonce = b"\xaa" * 32  # 32-byte deterministic nonce (probe, not real crypto)
    length = 4 + len(nonce)
    header = struct.pack(">BBH", 0x00, 0x00, length)
    return header + nonce


def _build_ikev2_packet(
    sa_payload: bytes,
    dh_group: int = 2,
) -> bytes:
    """Build a complete IKE_SA_INIT with SA + KE + Nonce payloads."""
    initiator_spi = os.urandom(8)
    responder_spi = b"\x00" * 8

    ke_payload = _ikev2_ke_payload(dh_group)
    nonce_payload = _ikev2_nonce_payload()

    # Chain: SA(next=KE=34) -> KE(next=Ni=40) -> Nonce(next=0)
    # Patch SA next_payload to 0x22 (KE=34)
    sa_payload = bytes([34]) + sa_payload[1:]
    # Patch KE next_payload to 0x28 (Nonce=40)
    ke_payload = bytes([40]) + ke_payload[1:]
    # Nonce next_payload already 0x00

    payloads = sa_payload + ke_payload + nonce_payload
    total_length = 28 + len(payloads)

    version = b"\x20"       # IKEv2
    exchange_type = b"\x22"  # IKE_SA_INIT
    flags = b"\x08"          # initiator
    message_id = b"\x00\x00\x00\x00"
    header = (
        initiator_spi
        + responder_spi
        + bytes([33])  # next_payload = SA (33)
        + version
        + exchange_type
        + flags
        + message_id
        + struct.pack(">I", total_length)
    )
    return header + payloads


def _ikev2_proposal_payloads() -> Sequence[bytes]:
    """Build IKE_SA_INIT packets with diverse cipher suites.

    Each packet is self-contained with SA + KE + Nonce.
    The KE dh_group must match the DH transform in the SA proposal.
    """
    proposals = []
    # Weak/legacy: 3DES + MD5 + DH1 (768-bit)
    proposals.append(_build_ikev2_packet(_ikev2_sa_payload([
        (1, 3),          # ENCR 3DES (no key_length attr needed)
        (2, 1),          # PRF HMAC-MD5
        (3, 1),          # INTEG HMAC-MD5-96
        (4, 1),          # DH Group 1
    ]), dh_group=1))
    # Common: AES-128-CBC + SHA1 + DH2 (1024-bit)
    proposals.append(_build_ikev2_packet(_ikev2_sa_payload([
        (1, 12, 128),    # ENCR AES-CBC 128-bit
        (2, 2),          # PRF HMAC-SHA1
        (3, 2),          # INTEG HMAC-SHA1-96
        (4, 2),          # DH Group 2
    ]), dh_group=2))
    # Strong: AES-256-CBC + SHA2-256 + DH14 (2048-bit)
    proposals.append(_build_ikev2_packet(_ikev2_sa_payload([
        (1, 12, 256),    # ENCR AES-CBC 256-bit
        (2, 5),          # PRF HMAC-SHA2-256
        (3, 12),         # INTEG HMAC-SHA2-256-128
        (4, 14),         # DH Group 14
    ]), dh_group=14))
    # Modern: AES-256-GCM + SHA2-384 + ECP256
    proposals.append(_build_ikev2_packet(_ikev2_sa_payload([
        (1, 20, 256),    # ENCR AES-GCM-16 256-bit
        (2, 7),          # PRF HMAC-SHA2-512
        (3, 0),          # INTEG NONE (GCM provides integrity)
        (4, 19),         # DH Group 19 (ECP256)
    ]), dh_group=19))
    return proposals


# ---------------------------------------------------------------------------
# Mega-proposal: all known transforms in a single IKEv2 proposal
# ---------------------------------------------------------------------------

# Comprehensive lists of transform (type, id [, key_len]) to offer.
# The server picks *one* of each type.

_MEGA_ENCR_TRANSFORMS: List[Tuple[int, ...]] = [
    # type=1  ENCR
    (1, 12, 256),   # AES-CBC 256
    (1, 12, 192),   # AES-CBC 192
    (1, 12, 128),   # AES-CBC 128
    (1, 13, 256),   # AES-CTR 256
    (1, 13, 192),   # AES-CTR 192
    (1, 13, 128),   # AES-CTR 128
    (1, 20, 256),   # AES-GCM-16 256
    (1, 20, 192),   # AES-GCM-16 192
    (1, 20, 128),   # AES-GCM-16 128
    (1, 19, 256),   # AES-GCM-12 256
    (1, 19, 128),   # AES-GCM-12 128
    (1, 18, 256),   # AES-GCM-8 256
    (1, 18, 128),   # AES-GCM-8 128
    (1, 14, 256),   # AES-CCM-8 256
    (1, 14, 128),   # AES-CCM-8 128
    (1, 15, 256),   # AES-CCM-12 256
    (1, 15, 128),   # AES-CCM-12 128
    (1, 16, 256),   # AES-CCM-16 256
    (1, 16, 128),   # AES-CCM-16 128
    (1, 28),        # CHACHA20-POLY1305
    (1, 23, 256),   # CAMELLIA-CBC 256
    (1, 23, 128),   # CAMELLIA-CBC 128
    (1, 3),         # 3DES
    (1, 2),         # DES
    (1, 11),        # NULL
]

_MEGA_PRF_TRANSFORMS: List[Tuple[int, ...]] = [
    (2, 5),   # PRF-HMAC-SHA2-256
    (2, 6),   # PRF-HMAC-SHA2-384
    (2, 7),   # PRF-HMAC-SHA2-512
    (2, 2),   # PRF-HMAC-SHA1
    (2, 4),   # PRF-AES128-XCBC
    (2, 8),   # PRF-AES128-CMAC
    (2, 1),   # PRF-HMAC-MD5
]

_MEGA_INTEG_TRANSFORMS: List[Tuple[int, ...]] = [
    (3, 12),  # HMAC-SHA2-256-128
    (3, 13),  # HMAC-SHA2-384-192
    (3, 14),  # HMAC-SHA2-512-256
    (3, 2),   # HMAC-SHA1-96
    (3, 5),   # AES-XCBC-96
    (3, 1),   # HMAC-MD5-96
    (3, 0),   # NONE (for AEAD ciphers like GCM)
]

_MEGA_DH_TRANSFORMS: List[Tuple[int, ...]] = [
    (4, 14),  # MODP2048
    (4, 15),  # MODP3072
    (4, 16),  # MODP4096
    (4, 19),  # ECP256
    (4, 20),  # ECP384
    (4, 21),  # ECP521
    (4, 31),  # CURVE25519
    (4, 32),  # CURVE448
    (4, 5),   # MODP1536
    (4, 2),   # MODP1024
    (4, 1),   # MODP768
]

# DH groups for which we have a fixed 256-byte dummy KE value
# (for groups > 256 bytes we'd need a bigger KE, but servers are
#  tolerant of INVALID_KE_PAYLOAD and will tell us what they want)
_KE_DH_GROUP_PREFERENCE = [14, 2, 19, 20, 1, 5, 15, 16, 21, 31, 32]


def _build_mega_ikev2_sa_payload(
    exclude_encr: Optional[List[Tuple[int, ...]]] = None,
) -> Tuple[bytes, int]:
    """Build a single SA payload with ALL transforms, returning (sa_bytes, dh_group).

    If *exclude_encr* is given, those ENCR transforms are removed from the
    mega-proposal so we can iterate to discover additional accepted suites.
    Returns the DH group used for the KE payload (first in preference list
    that is still in the DH transforms).
    """
    encr = list(_MEGA_ENCR_TRANSFORMS)
    if exclude_encr:
        exclude_set = {tuple(e) for e in exclude_encr}
        encr = [t for t in encr if tuple(t) not in exclude_set]
    if not encr:
        return b"", 14  # nothing left

    all_transforms = encr + _MEGA_PRF_TRANSFORMS + _MEGA_INTEG_TRANSFORMS + _MEGA_DH_TRANSFORMS
    dh_group = _MEGA_DH_TRANSFORMS[0][1]  # default
    for dh_pref in _KE_DH_GROUP_PREFERENCE:
        if any(t[1] == dh_pref for t in _MEGA_DH_TRANSFORMS):
            dh_group = dh_pref
            break

    sa_payload = _ikev2_sa_payload(all_transforms)
    return sa_payload, dh_group


def _build_mega_ikev2_packet(
    exclude_encr: Optional[List[Tuple[int, ...]]] = None,
) -> Optional[bytes]:
    """Build a complete IKE_SA_INIT using the mega-proposal."""
    sa, dh = _build_mega_ikev2_sa_payload(exclude_encr)
    if not sa:
        return None
    return _build_ikev2_packet(sa, dh_group=dh)


def _extract_accepted_transforms(metadata: Dict[str, str]) -> Optional[Dict[int, Tuple[int, ...]]]:
    """Parse accepted transforms from the 'proposals' metadata field.

    Returns a dict mapping transform_type → (type, id [, key_len]) tuple,
    or None if not parseable.  Format of proposals field example:
        ``ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048``
    """
    proposals_str = metadata.get("proposals", "")
    if not proposals_str:
        return None

    # Take the first proposal (before any ";")
    first = proposals_str.split(";")[0]
    result: Dict[int, Tuple[int, ...]] = {}

    for part in first.split(","):
        part = part.strip()
        if ":" not in part:
            continue
        type_label, name_with_kl = part.split(":", 1)
        type_label = type_label.strip()
        name_with_kl = name_with_kl.strip()

        # Find the type number
        t_type = None
        for tid, label in _IKE_TYPE_LABELS.items():
            if label == type_label:
                t_type = tid
                break
        if t_type is None:
            continue

        # Extract key length if present: e.g. "AES-CBC(256)"
        key_len = None
        if "(" in name_with_kl and name_with_kl.endswith(")"):
            base_name, kl_str = name_with_kl[:-1].split("(", 1)
            try:
                key_len = int(kl_str)
            except ValueError:
                base_name = name_with_kl
        else:
            base_name = name_with_kl

        # Reverse-lookup: find the transform ID from the name
        name_map = _IKE_TRANSFORM_MAPS.get(t_type, {})
        t_id = None
        for tid, tname in name_map.items():
            if tname == base_name:
                t_id = tid
                break
        if t_id is None:
            # Try matching with "NONE" for INTEG type 0
            if base_name == "NONE" and t_type == 3:
                t_id = 0
            else:
                continue

        if key_len is not None:
            result[t_type] = (t_type, t_id, key_len)
        else:
            result[t_type] = (t_type, t_id)

    return result if result else None


def _ikev2_enumerate_suites(
    host: str,
    port: int,
    config: VpnAnalysisConfig,
    service: VpnService,
) -> List[Dict[str, str]]:
    """Send mega-proposals iteratively to discover all accepted IKE cipher suites.

    We send a mega-proposal with all known transforms.  The server picks its
    preferred combination.  We record the accepted ENCR transform, exclude it,
    and re-send.  This continues until the server rejects or we hit the limit.

    If the server returns ``INVALID_KE_PAYLOAD``, we retry with a different
    DH group (the notification data often contains the preferred group).

    Returns a list of metadata dicts, one per accepted suite.
    """
    timeout = config.timeout_seconds
    accepted_suites: List[Dict[str, str]] = []
    excluded_encr: List[Tuple[int, ...]] = []

    for iteration in range(config.max_ike_iterations):
        packet = _build_mega_ikev2_packet(exclude_encr=excluded_encr)
        if packet is None:
            break

        if service == "ike-natt":
            packet = b"\x00\x00\x00\x00" + packet

        response: Optional[bytes] = None
        for _ in range(max(1, config.udp_retries)):
            response = _udp_exchange(host, port, packet, timeout)
            if response:
                break

        if not response:
            break

        if service == "ike-natt" and response.startswith(b"\x00\x00\x00\x00"):
            response = response[4:]

        metadata = _parse_ike_response(response)

        # Check for INVALID_KE_PAYLOAD — server wants a different DH group
        notifications = metadata.get("notifications", "")
        if "INVALID_KE_PAYLOAD" in notifications:
            # TODO: could parse preferred DH group from notify data and retry
            # For now, try once more with DH group 2 (MODP1024) as fallback
            log.debug(
                "%s:%d INVALID_KE_PAYLOAD on iteration %d, retrying with DH2",
                host, port, iteration,
            )
            # Rebuild with a DH2 KE
            sa, _ = _build_mega_ikev2_sa_payload(exclude_encr=excluded_encr)
            if not sa:
                break
            packet = _build_ikev2_packet(sa, dh_group=2)
            if service == "ike-natt":
                packet = b"\x00\x00\x00\x00" + packet
            response = None
            for _ in range(max(1, config.udp_retries)):
                response = _udp_exchange(host, port, packet, timeout)
                if response:
                    break
            if not response:
                break
            if service == "ike-natt" and response.startswith(b"\x00\x00\x00\x00"):
                response = response[4:]
            metadata = _parse_ike_response(response)

        # Check for NO_PROPOSAL_CHOSEN — server rejected everything
        notifications = metadata.get("notifications", "")
        if "NO_PROPOSAL_CHOSEN" in notifications:
            log.debug(
                "%s:%d NO_PROPOSAL_CHOSEN on iteration %d — enumeration complete",
                host, port, iteration,
            )
            break

        # Check if we got proposals back (server accepted a suite)
        proposals = metadata.get("proposals", "")
        if not proposals:
            break

        accepted_suites.append(metadata)
        log.info(
            "%s:%d accepted suite #%d: %s",
            host, port, iteration + 1, proposals,
        )

        # Extract the ENCR transform so we can exclude it next round
        accepted = _extract_accepted_transforms(metadata)
        if accepted and 1 in accepted:
            excluded_encr.append(accepted[1])
        else:
            # Can't determine what to exclude — stop iterating
            break

    return accepted_suites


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


# Valid OpenVPN opcodes (upper 5 bits of first byte).  RFC / OpenVPN source.
_OPENVPN_VALID_OPCODES = frozenset(range(1, 11))  # 1..10


def _is_openvpn_response(data: bytes) -> bool:
    """Return True if *data* looks like an OpenVPN control-channel response.

    The first byte encodes ``(opcode << 3) | key_id``.  Valid opcodes for a
    server reset response are 5 (HARD_RESET_SERVER_V2) and 6 (SOFT_RESET_V1)
    but we accept any opcode in 1..10 to be tolerant.  HTTP error responses,
    TLS alerts, and other plaintext protocols will never match.
    """
    if not data or len(data) < 2:
        return False
    opcode = (data[0] >> 3) & 0x1F
    if opcode not in _OPENVPN_VALID_OPCODES:
        return False
    # Reject plaintext protocols: if the first 8 bytes are all printable
    # ASCII (0x20-0x7E plus \r \n), it's almost certainly not OpenVPN.
    # OpenVPN binary responses contain session-ID bytes that are non-printable.
    check_len = min(len(data), 8)
    printable = all(0x20 <= b <= 0x7E or b in (0x0D, 0x0A) for b in data[:check_len])
    if printable:
        return False
    return True


def _wireguard_probe_payload() -> bytes:
    return b"\x01\x00\x00\x00" + (b"\x00" * 28)


_IKE_EXCHANGE_NAMES: Dict[int, str] = {
    0x22: "IKE_SA_INIT",
    0x23: "IKE_AUTH",
    0x24: "CREATE_CHILD_SA",
    0x25: "INFORMATIONAL",
    # IKEv1
    0x02: "IDENTITY_PROTECT",
    0x04: "AGGRESSIVE",
    0x05: "INFORMATIONAL_V1",
}


def _ike_flags_str(flags: int, ikev2: bool) -> str:
    parts: List[str] = []
    if ikev2:
        if flags & 0x08:
            parts.append("initiator")
        if flags & 0x20:
            parts.append("response")
        if flags & 0x10:
            parts.append("version")
    else:
        if flags & 0x01:
            parts.append("encryption")
        if flags & 0x02:
            parts.append("commit")
        if flags & 0x04:
            parts.append("auth_only")
    return ",".join(parts) if parts else f"0x{flags:02x}"


def _parse_ike_response(data: bytes) -> Dict[str, str]:
    if len(data) < 28:
        return {}
    initiator_spi = _hex(data[0:8])
    responder_spi = _hex(data[8:16])
    version_byte = data[17]
    exchange_type = data[18]
    flags = data[19]
    ikev2 = version_byte == 0x20
    ike_version = "IKEv2" if ikev2 else (
        "IKEv1" if version_byte == 0x10 else f"unknown(0x{version_byte:02x})"
    )
    exchange_name = _IKE_EXCHANGE_NAMES.get(exchange_type, f"0x{exchange_type:02x}")
    metadata = {
        "initiator_spi": initiator_spi,
        "responder_spi": responder_spi,
        "ike_version": ike_version,
        "exchange_type": exchange_name,
        "flags": _ike_flags_str(flags, ikev2),
    }
    metadata.update(_parse_ike_payloads(data))
    return metadata


def _parse_ike_payloads(data: bytes) -> Dict[str, str]:
    metadata: Dict[str, str] = {}
    if len(data) < 28:
        return metadata
    next_payload = data[16]
    version = data[17]
    offset = 28
    vendor_ids: List[str] = []
    proposals: List[str] = []
    notifications: List[str] = []
    while next_payload != 0 and offset + 4 <= len(data):
        payload_type = next_payload
        next_payload = data[offset]
        payload_length = struct.unpack(">H", data[offset + 2: offset + 4])[0]
        if payload_length < 4 or offset + payload_length > len(data):
            break
        payload_data = data[offset + 4: offset + payload_length]
        if payload_type in (33, 1):  # SA (IKEv2=33, IKEv1=1)
            if version == 0x20:
                proposals.extend(_parse_ike_sa_payload(payload_data))
        if payload_type in (43, 13):  # Vendor ID (IKEv2=43, IKEv1=13)
            if payload_data:
                vendor_ids.append(_hex(payload_data))
        if payload_type in (41, 11):  # Notify (IKEv2=41, IKEv1=11)
            notifications.extend(_parse_ike_notify(payload_data, ikev2=(version == 0x20)))
        offset += payload_length
    if vendor_ids:
        metadata["vendor_ids"] = ",".join(vendor_ids)
    if proposals:
        metadata["proposals"] = ";".join(proposals)
    if notifications:
        metadata["notifications"] = ",".join(notifications)
    return metadata


def _parse_ike_sa_payload(payload: bytes) -> List[str]:
    """Parse SA payload data (after SA generic header removed).

    Structure: one or more Proposal sub-structures, each with generic header
    (4 bytes) + proposal-specific (num, proto_id, spi_size, num_transforms)
    + SPI (spi_size bytes) + Transform sub-structures.
    """
    proposals: List[str] = []
    offset = 0
    while offset + 8 <= len(payload):
        proposal_length = struct.unpack(">H", payload[offset + 2: offset + 4])[0]
        if proposal_length < 8 or offset + proposal_length > len(payload):
            break
        # proposal-specific fields start at offset+4
        spi_size = payload[offset + 6] if offset + 7 <= len(payload) else 0
        transforms_offset = 8 + spi_size  # 4 (generic) + 4 (specific) + spi_size
        transforms_data = payload[offset + transforms_offset: offset + proposal_length]
        transforms = _parse_ike_transforms(transforms_data)
        if transforms:
            proposals.append(",".join(transforms))
        offset += proposal_length
    return proposals


def _parse_ike_notify(payload: bytes, *, ikev2: bool = True) -> List[str]:
    """Parse an IKE Notify payload (after the generic 4-byte header is stripped).

    IKEv2 (RFC 7296 §3.10):  protocol_id(1) + spi_size(1) + notify_type(2) [+ SPI + data]
    IKEv1 (RFC 2408 §3.14):  doi(4) + protocol_id(1) + spi_size(1) + notify_type(2) [+ SPI + data]
    """
    if ikev2:
        if len(payload) < 4:
            return []
        notify_type = struct.unpack(">H", payload[2:4])[0]
    else:
        if len(payload) < 8:
            return []
        notify_type = struct.unpack(">H", payload[6:8])[0]
    name = _IKE_NOTIFY_NAMES.get(notify_type, str(notify_type))
    return [f"notify:{name}"]


_IKE_NOTIFY_NAMES: Dict[int, str] = {
    1: "UNSUPPORTED_CRITICAL_PAYLOAD",
    4: "INVALID_IKE_SPI",
    5: "INVALID_MAJOR_VERSION",
    7: "INVALID_SYNTAX",
    9: "INVALID_MESSAGE_ID",
    11: "INVALID_SPI",
    14: "NO_PROPOSAL_CHOSEN",
    17: "INVALID_KE_PAYLOAD",
    24: "AUTHENTICATION_FAILED",
    34: "SINGLE_PAIR_REQUIRED",
    35: "NO_ADDITIONAL_SAS",
    36: "INTERNAL_ADDRESS_FAILURE",
    37: "FAILED_CP_REQUIRED",
    38: "TS_UNACCEPTABLE",
    39: "INVALID_SELECTORS",
    16384: "INITIAL_CONTACT",
    16385: "SET_WINDOW_SIZE",
    16386: "ADDITIONAL_TS_POSSIBLE",
    16387: "IPCOMP_SUPPORTED",
    16388: "NAT_DETECTION_SOURCE_IP",
    16389: "NAT_DETECTION_DESTINATION_IP",
    16390: "COOKIE",
    16391: "USE_TRANSPORT_MODE",
    16392: "HTTP_CERT_LOOKUP_SUPPORTED",
    16393: "REKEY_SA",
    16394: "ESP_TFC_PADDING_NOT_SUPPORTED",
    16395: "NON_FIRST_FRAGMENTS_ALSO",
    16396: "MOBIKE_SUPPORTED",
    16397: "ADDITIONAL_IP4_ADDRESS",
    16398: "ADDITIONAL_IP6_ADDRESS",
    16399: "NO_ADDITIONAL_ADDRESSES",
    16400: "UPDATE_SA_ADDRESSES",
    16401: "COOKIE2",
    16402: "NO_NATS_ALLOWED",
    16403: "AUTH_LIFETIME",
    16404: "MULTIPLE_AUTH_SUPPORTED",
    16405: "ANOTHER_AUTH_FOLLOWS",
    16406: "REDIRECT_SUPPORTED",
    16407: "REDIRECT",
    16408: "REDIRECTED_FROM",
    16409: "TICKET_LT_OPAQUE",
    16410: "TICKET_REQUEST",
    16411: "TICKET_ACK",
    16412: "TICKET_NACK",
    16413: "TICKET_OPAQUE",
    16414: "LINK_ID",
    16415: "USE_WESP_MODE",
    16416: "ROHC_SUPPORTED",
    16417: "EAP_ONLY_AUTHENTICATION",
    16418: "CHILDLESS_IKEV2_SUPPORTED",
    16419: "QUICK_CRASH_DETECTION",
    16420: "IKEV2_MESSAGE_ID_SYNC_SUPPORTED",
    16421: "IPSEC_REPLAY_COUNTER_SYNC_SUPPORTED",
    16422: "IKEV2_MESSAGE_ID_SYNC",
    16423: "IPSEC_REPLAY_COUNTER_SYNC",
    16424: "SECURE_PASSWORD_METHODS",
    16425: "PSK_PERSIST",
    16426: "PSK_CONFIRM",
    16427: "ERX_SUPPORTED",
    16428: "IFOM_CAPABILITY",
    16429: "SENDER_REQUEST_ID",
    16430: "IKEV2_FRAGMENTATION_SUPPORTED",
    16431: "SIGNATURE_HASH_ALGORITHMS",
}
def _parse_ike_transforms(payload: bytes) -> List[str]:
    """Parse IKEv2 Transform sub-structures (RFC 7296 §3.3.2).

    Each transform: last(1) + reserved(1) + length(2) + type(1) + reserved(1) + id(2) [+ attrs]
    """
    transforms: List[str] = []
    offset = 0
    while offset + 8 <= len(payload):
        t_length = struct.unpack(">H", payload[offset + 2: offset + 4])[0]
        if t_length < 8 or offset + t_length > len(payload):
            break
        t_type = payload[offset + 4]
        t_id = struct.unpack(">H", payload[offset + 6: offset + 8])[0]
        name = _ike_transform_name(t_type, t_id)
        # Check for key_length attribute (type 14, TV format bit 0x8000)
        if t_length >= 12:
            attr_type = struct.unpack(">H", payload[offset + 8: offset + 10])[0]
            if attr_type == 0x800E:  # Key Length attribute
                key_len = struct.unpack(">H", payload[offset + 10: offset + 12])[0]
                name += f"({key_len})"
        transforms.append(name)
        offset += t_length
    return transforms


# ---------------------------------------------------------------------------
# IKEv2 transform type / id → human-readable name maps
# ---------------------------------------------------------------------------

_IKE_ENCR_NAMES: Dict[int, str] = {
    1: "DES-IV64", 2: "DES", 3: "3DES", 4: "RC5", 5: "IDEA",
    6: "CAST", 7: "BLOWFISH", 8: "3IDEA", 9: "DES-IV32",
    11: "NULL", 12: "AES-CBC", 13: "AES-CTR",
    14: "AES-CCM-8", 15: "AES-CCM-12", 16: "AES-CCM-16",
    18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16",
    23: "CAMELLIA-CBC", 24: "CAMELLIA-CTR", 25: "CAMELLIA-CCM-8",
    26: "CAMELLIA-CCM-12", 27: "CAMELLIA-CCM-16",
    28: "CHACHA20-POLY1305",
}

_IKE_PRF_NAMES: Dict[int, str] = {
    1: "PRF-HMAC-MD5", 2: "PRF-HMAC-SHA1", 3: "PRF-HMAC-TIGER",
    4: "PRF-AES128-XCBC", 5: "PRF-HMAC-SHA2-256", 6: "PRF-HMAC-SHA2-384",
    7: "PRF-HMAC-SHA2-512", 8: "PRF-AES128-CMAC",
}

_IKE_INTEG_NAMES: Dict[int, str] = {
    1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 3: "DES-MAC",
    4: "KPDK-MD5", 5: "AES-XCBC-96",
    12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192",
    14: "HMAC-SHA2-512-256",
}

_IKE_DH_NAMES: Dict[int, str] = {
    1: "MODP768", 2: "MODP1024", 5: "MODP1536",
    14: "MODP2048", 15: "MODP3072", 16: "MODP4096",
    17: "MODP6144", 18: "MODP8192",
    19: "ECP256", 20: "ECP384", 21: "ECP521",
    22: "MODP1024-160", 23: "MODP2048-224", 24: "MODP2048-256",
    25: "ECP192", 26: "ECP224",
    27: "BRAINPOOL-P224", 28: "BRAINPOOL-P256",
    29: "BRAINPOOL-P384", 30: "BRAINPOOL-P512",
    31: "CURVE25519", 32: "CURVE448",
}

_IKE_TRANSFORM_MAPS: Dict[int, Dict[int, str]] = {
    1: _IKE_ENCR_NAMES,   # ENCR
    2: _IKE_PRF_NAMES,    # PRF
    3: _IKE_INTEG_NAMES,  # INTEG
    4: _IKE_DH_NAMES,     # DH
}

_IKE_TYPE_LABELS: Dict[int, str] = {
    1: "ENCR", 2: "PRF", 3: "INTEG", 4: "DH",
}


def _ike_transform_name(t_type: int, t_id: int) -> str:
    """Return a human-readable IKE transform string."""
    label = _IKE_TYPE_LABELS.get(t_type, f"type{t_type}")
    names = _IKE_TRANSFORM_MAPS.get(t_type, {})
    name = names.get(t_id, f"id{t_id}")
    return f"{label}:{name}"


def _tls_fingerprint(host: str, port: int, timeout: float) -> Optional[Dict[str, str]]:
    context = ssl._create_unverified_context()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    sock.settimeout(timeout)
    try:
        with context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False) as tls_sock:
            tls_sock.settimeout(timeout)
            tls_sock.do_handshake()
            cipher = tls_sock.cipher() or (None, None, None)
            cert_der = tls_sock.getpeercert(binary_form=True)
            cert_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
            return {
                "tls_version": tls_sock.version() or "",
                "cipher": cipher[0] or "",
                "cert_sha256": cert_sha256 or "",
            }
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _default_vpn_probe(
    host: str,
    port: int,
    config: VpnAnalysisConfig,
    service: VpnService,
    protocol: VpnProtocol,
) -> VpnProbeResult:
    timeout = config.timeout_seconds
    metadata: Dict[str, str] = {}

    if service.startswith("ike"):
        # ----- NEW: mega-proposal enumeration -----
        if config.enumerate_suites:
            accepted = _ikev2_enumerate_suites(host, port, config, service)
            if accepted:
                # Use the first accepted suite as the "canonical" metadata
                # but also store ALL accepted suites as semicolon-separated proposals
                merged_metadata: Dict[str, str] = dict(accepted[0])
                # Combine all proposals into one field
                all_proposals = [m.get("proposals", "") for m in accepted if m.get("proposals")]
                if all_proposals:
                    merged_metadata["proposals"] = ";".join(all_proposals)
                merged_metadata["accepted_suite_count"] = str(len(accepted))
                return VpnProbeResult(
                    success=True,
                    response_hex=accepted[0].get("initiator_spi", ""),
                    metadata=merged_metadata,
                    error=None,
                )
            # Mega-proposal got no acceptance — fall through to legacy probes
            log.debug(
                "%s:%d mega-proposal got no acceptance, trying legacy probes",
                host, port,
            )

        # ----- Legacy: individual proposals (fallback) -----
        payloads = _ikev2_proposal_payloads() + [_ikev1_sa_init_payload()]
        for payload in payloads:
            if service == "ike-natt":
                payload = b"\x00\x00\x00\x00" + payload
            for _ in range(max(1, config.udp_retries)):
                response = _udp_exchange(host, port, payload, timeout)
                if response:
                    if service == "ike-natt" and response.startswith(b"\x00\x00\x00\x00"):
                        response = response[4:]
                    metadata.update(_parse_ike_response(response))
                    return VpnProbeResult(
                        success=True,
                        response_hex=_hex(response),
                        metadata=metadata,
                        error=None,
                    )
        return VpnProbeResult(
            success=False,
            response_hex=None,
            metadata=metadata,
            error="no_response",
        )

    if service.startswith("openvpn"):
        if protocol == "tcp":
            response = _openvpn_tcp_reset_probe(host, port, timeout)
            if response:
                metadata["openvpn_tcp_reset"] = "true"
                return VpnProbeResult(
                    success=True,
                    response_hex=_hex(response),
                    metadata=metadata,
                    error=None,
                )
        payloads = _openvpn_reset_payloads()
        for payload in payloads:
            for _ in range(max(1, config.udp_retries)):
                if protocol == "udp":
                    response = _udp_exchange(host, port, payload, timeout)
                else:
                    response = _tcp_exchange(host, port, payload, timeout)
                if response and _is_openvpn_response(response):
                    metadata["openvpn_reset_response"] = "true"
                    return VpnProbeResult(
                        success=True,
                        response_hex=_hex(response),
                        metadata=metadata,
                        error=None,
                    )
        return VpnProbeResult(
            success=False,
            response_hex=None,
            metadata=metadata,
            error="no_response",
        )

    if service == "wireguard":
        payload = _wireguard_probe_payload()
        for _ in range(max(1, config.udp_retries)):
            response = _udp_exchange(host, port, payload, timeout)
            if response:
                msg_type = struct.unpack("<I", response[:4])[0] if len(response) >= 4 else 0
                metadata["wg_message_type"] = str(msg_type)
                return VpnProbeResult(
                    success=True,
                    response_hex=_hex(response),
                    metadata=metadata,
                    error=None,
                )
        return VpnProbeResult(
            success=False,
            response_hex=None,
            metadata=metadata,
            error="no_response",
        )

    return VpnProbeResult(
        success=False,
        response_hex=None,
        metadata=metadata,
        error="unsupported_service",
    )


def _normalize_ports(
    open_tcp_ports: Iterable[int],
    udp_ports: Iterable[int],
    service_ports: Dict[Tuple[VpnProtocol, int], VpnService],
) -> List[Tuple[VpnProtocol, int]]:
    ports: List[Tuple[VpnProtocol, int]] = []
    for port in open_tcp_ports:
        key = ("tcp", port)
        if key in service_ports:
            ports.append(key)
    for port in udp_ports:
        key = ("udp", port)
        if key in service_ports:
            ports.append(key)
    return ports


def analyze_vpn_services(
    target: Target,
    ports: Iterable[Tuple[VpnProtocol, int]],
    *,
    config: Optional[VpnAnalysisConfig] = None,
    probe: Optional[VpnProbe] = None,
) -> VpnAnalysisReport:
    config = config or VpnAnalysisConfig()
    probe = probe or _default_vpn_probe
    service_ports = config.service_ports or DEFAULT_VPN_PORTS

    ports_list = [port for port in ports if port in service_ports]
    report = VpnAnalysisReport(target=target)
    if not ports_list:
        return report

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(probe, str(target.value), port, config, service_ports[(proto, port)], proto): (proto, port)
            for proto, port in ports_list
        }
        for future in as_completed(future_map):
            proto, port = future_map[future]
            service = service_ports[(proto, port)]
            try:
                result = future.result()
            except Exception as exc:
                result = VpnProbeResult(
                    success=False,
                    response_hex=None,
                    metadata={},
                    error=str(exc),
                )
            if config.require_response and not result.success:
                continue
            report.results.append(
                VpnAnalysisResult(
                    target=target,
                    protocol=proto,
                    port=port,
                    service=service,
                    success=result.success,
                    response_hex=result.response_hex,
                    metadata=result.metadata,
                    error=result.error,
                )
            )
    return report


def analyze_vpn_from_scans(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    analysis_config: Optional[VpnAnalysisConfig] = None,
    probe: Optional[VpnProbe] = None,
) -> Tuple[TcpScanReport, VpnAnalysisReport]:
    analysis_config = analysis_config or VpnAnalysisConfig()
    tcp_config = tcp_config or TcpScanConfig()
    scan_report = scan_tcp_ports(target, ports=analysis_config.tcp_ports, config=tcp_config)
    service_ports = analysis_config.service_ports or DEFAULT_VPN_PORTS
    ports = _normalize_ports(scan_report.open_ports, analysis_config.udp_ports, service_ports)
    analysis_report = analyze_vpn_services(
        target,
        ports,
        config=analysis_config,
        probe=probe,
    )
    return scan_report, analysis_report
