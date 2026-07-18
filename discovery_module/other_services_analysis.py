from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports
from .target_parser import Target


OtherServiceProbe = Callable[[str, int, "OtherServicesConfig", str, str], "OtherServiceProbeResult"]


@dataclass
class OtherServicesConfig:
    timeout_seconds: float = 4.0
    retries: int = 1
    max_workers: int = 30
    verify_cert: bool = False
    allow_legacy_tls: bool = True
    rdp_response_timeout: float = 3.0
    snmp_community: str = "public"


@dataclass(frozen=True)
class OtherServiceProbeResult:
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    response_hex: Optional[str]
    metadata: Dict[str, str]
    error: Optional[str]


@dataclass(frozen=True)
class OtherServiceResult:
    target: Target
    service: str
    protocol: str
    port: int
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    response_hex: Optional[str]
    metadata: Dict[str, str]
    error: Optional[str]


@dataclass
class OtherServicesReport:
    target: Target
    results: List[OtherServiceResult] = field(default_factory=list)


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


def _dns_version_query_payload() -> bytes:
    return (
        b"\x1a\x2c"
        b"\x01\x00"
        b"\x00\x01"
        b"\x00\x00"
        b"\x00\x00"
        b"\x00\x00"
        b"\x07version\x04bind\x00"
        b"\x00\x10"
        b"\x00\x03"
    )


def _snmp_get_payload(community: str = "public") -> bytes:
    c = community.encode("utf-8")
    if len(c) > 127:
        c = c[:127]
    pdu_inner = (
        b"\x02\x04\x70\x6b\x2f\x0b"
        + b"\x02\x01\x00"
        + b"\x02\x01\x00"
        + b"\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    )
    pdu = b"\xa0" + bytes([len(pdu_inner)]) + pdu_inner
    inner = b"\x02\x01\x01" + b"\x04" + bytes([len(c)]) + c + pdu
    return b"\x30" + bytes([len(inner)]) + inner


def _ber_read_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("BER length out of bounds")
    first = data[offset]
    if first & 0x80 == 0:
        return first, offset + 1
    num = first & 0x7F
    if num == 0 or offset + 1 + num > len(data):
        raise ValueError("BER length invalid")
    length = int.from_bytes(data[offset + 1 : offset + 1 + num], "big")
    return length, offset + 1 + num


def _ber_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("BER tag out of bounds")
    tag = data[offset]
    length, cursor = _ber_read_length(data, offset + 1)
    end = cursor + length
    if end > len(data):
        raise ValueError("BER value out of bounds")
    return tag, data[cursor:end], end


def _parse_snmp_response(data: bytes) -> Dict[str, str]:
    metadata: Dict[str, str] = {}
    try:
        tag, value, cursor = _ber_read_tlv(data, 0)
        if tag != 0x30:
            return metadata
        tag, version_bytes, cursor = _ber_read_tlv(value, 0)
        if tag == 0x02 and version_bytes:
            version_int = int.from_bytes(version_bytes, "big", signed=False)
            metadata["snmp_version"] = f"v{version_int + 1}"
        tag, community_bytes, cursor = _ber_read_tlv(value, cursor)
        if tag == 0x04:
            try:
                metadata["community"] = community_bytes.decode("utf-8", errors="ignore")
            except Exception:
                metadata["community"] = community_bytes.hex()
        tag, pdu_value, cursor = _ber_read_tlv(value, cursor)
        if tag in (0xA0, 0xA2):
            _, pdu_inner, _ = _ber_read_tlv(pdu_value, 0)
            _, pdu_inner, _ = _ber_read_tlv(pdu_inner, 0)
            tag, varbind_list, _ = _ber_read_tlv(pdu_inner, 0)
            if tag == 0x30:
                tag, varbind, _ = _ber_read_tlv(varbind_list, 0)
                if tag == 0x30:
                    tag, oid_bytes, _ = _ber_read_tlv(varbind, 0)
                    if tag == 0x06 and oid_bytes:
                        oid_parts = [oid_bytes[0] // 40, oid_bytes[0] % 40]
                        value_part = oid_bytes[1:]
                        value = 0
                        for byte in value_part:
                            value = (value << 7) | (byte & 0x7F)
                            if byte & 0x80 == 0:
                                oid_parts.append(value)
                                value = 0
                        metadata["oid"] = ".".join(str(part) for part in oid_parts)
    except Exception:
        return metadata
    return metadata


def _parse_dns_flags(data: bytes) -> Dict[str, str]:
    if len(data) < 4:
        return {}
    flags = int.from_bytes(data[2:4], "big")
    rd = bool(flags & 0x0100)
    ra = bool(flags & 0x0080)
    rcode = flags & 0x000F
    return {
        "rd": str(rd).lower(),
        "ra": str(ra).lower(),
        "rcode": str(rcode),
    }


def _extract_ascii_strings(data: bytes) -> List[str]:
    strings: List[str] = []
    current: List[int] = []
    for byte in data:
        if 32 <= byte <= 126:
            current.append(byte)
        else:
            if len(current) >= 4:
                strings.append(bytes(current).decode("ascii", errors="ignore"))
            current = []
    if len(current) >= 4:
        strings.append(bytes(current).decode("ascii", errors="ignore"))
    return strings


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


def _tls_handshake(host: str, port: int, config: OtherServicesConfig) -> OtherServiceProbeResult:
    context = ssl.create_default_context() if config.verify_cert else ssl._create_unverified_context()
    if config.allow_legacy_tls and hasattr(ssl, "TLSVersion"):
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
        except Exception:
            pass
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=1")
        except Exception:
            pass
    try:
        sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
    except OSError as exc:
        return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, str(exc))
    sock.settimeout(config.timeout_seconds)
    try:
        with context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False) as tls_sock:
            tls_sock.settimeout(config.timeout_seconds)
            tls_sock.do_handshake()
            tls_version = tls_sock.version()
            cipher = tls_sock.cipher() or (None, None, None)
            cert_der = tls_sock.getpeercert(binary_form=True)
            cert_pem = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else None
            cert_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
            return OtherServiceProbeResult(
                success=True,
                tls_version=tls_version,
                cipher_name=cipher[0],
                cipher_bits=cipher[2],
                cert_pem=cert_pem,
                cert_sha256=cert_sha256,
                response_hex=None,
                metadata={},
                error=None,
            )
    except Exception as exc:
        return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, str(exc))
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _tls_handshake_on_socket(sock: socket.socket, host: str, config: OtherServicesConfig) -> OtherServiceProbeResult:
    context = ssl.create_default_context() if config.verify_cert else ssl._create_unverified_context()
    if config.allow_legacy_tls and hasattr(ssl, "TLSVersion"):
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
        except Exception:
            pass
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=1")
        except Exception:
            pass
    try:
        with context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False) as tls_sock:
            tls_sock.settimeout(config.timeout_seconds)
            tls_sock.do_handshake()
            tls_version = tls_sock.version()
            cipher = tls_sock.cipher() or (None, None, None)
            cert_der = tls_sock.getpeercert(binary_form=True)
            cert_pem = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else None
            cert_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
            return OtherServiceProbeResult(
                success=True,
                tls_version=tls_version,
                cipher_name=cipher[0],
                cipher_bits=cipher[2],
                cert_pem=cert_pem,
                cert_sha256=cert_sha256,
                response_hex=None,
                metadata={},
                error=None,
            )
    except Exception as exc:
        return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, str(exc))


def _rdp_connection_request(requested_protocols: int) -> bytes:
    cookie = b"Cookie: mstshash=rtp\r\n"
    neg_req = b"\x01\x00\x08\x00" + struct.pack("<I", requested_protocols)
    x224_fixed = b"\xe0\x00\x00\x00\x00\x00"
    li = len(x224_fixed) + len(cookie) + len(neg_req)
    x224 = bytes([li]) + x224_fixed + cookie + neg_req
    tpkt_len = 4 + len(x224)
    return bytes([0x03, 0x00]) + struct.pack(">H", tpkt_len) + x224


def _rdp_basic_connection_request() -> bytes:
    neg_req = b"\x01\x00\x08\x00\x00\x00\x00\x00"
    x224_fixed = b"\xe0\x00\x00\x00\x00\x00"
    li = len(x224_fixed) + len(neg_req)
    x224 = bytes([li]) + x224_fixed + neg_req
    tpkt_len = 4 + len(x224)
    return bytes([0x03, 0x00]) + struct.pack(">H", tpkt_len) + x224


def _recv_with_retries(sock: socket.socket, attempts: int, delay_seconds: float = 0.2) -> bytes:
    data = b""
    for _ in range(max(1, attempts)):
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            chunk = b""
        if chunk:
            data += chunk
            if len(data) >= 11:
                break
        else:
            break
        time.sleep(delay_seconds)
    return data


def _is_rdp_confirm(response: bytes) -> bool:
    return len(response) >= 11 and response[0] == 0x03 and response[5] == 0xD0


def _parse_rdp_negotiation(response: bytes) -> Optional[int]:
    if len(response) < 11:
        return None
    if response[0] != 0x03 or response[5] != 0xD0:
        return None
    if len(response) >= 19:
        neg_type = response[11]
        if neg_type == 0x02:
            return int.from_bytes(response[15:19], "little")
        if neg_type == 0x03:
            return -1
    return None


def _rdp_tls_probe(host: str, port: int, config: OtherServicesConfig) -> OtherServiceProbeResult:
    last_error: Optional[str] = None
    requested_protocols_list = [0x01, 0x03, 0x00]
    response_timeout = min(config.timeout_seconds, max(0.5, config.rdp_response_timeout))
    deadline = time.time() + response_timeout * max(1, config.retries) * len(requested_protocols_list) * 2
    for _ in range(max(1, config.retries)):
        for requested_protocols in requested_protocols_list:
            if time.time() > deadline:
                return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, "rdp_timeout")
            try:
                sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
            except OSError as exc:
                last_error = str(exc)
                continue
            sock.settimeout(config.timeout_seconds)
            try:
                sock.sendall(_rdp_connection_request(requested_protocols))
                sock.settimeout(response_timeout)
                response = _recv_with_retries(sock, 3)
                selected_protocol = _parse_rdp_negotiation(response) if response else None
                if selected_protocol == -1:
                    last_error = "rdp_negotiation_failure"
                    continue
                if selected_protocol is not None and selected_protocol & 0x01 == 0:
                    last_error = "rdp_no_tls"
                    continue
                if selected_protocol is not None and selected_protocol & 0x03 == 0x03:
                    metadata = {"rdp_requires_nla": "true", "selected_protocol": hex(selected_protocol)}
                    return OtherServiceProbeResult(
                        success=False,
                        tls_version=None,
                        cipher_name=None,
                        cipher_bits=None,
                        cert_pem=None,
                        cert_sha256=None,
                        response_hex=None,
                        metadata=metadata,
                        error="rdp_requires_nla",
                    )
                if selected_protocol is None:
                    if _is_rdp_confirm(response):
                        return OtherServiceProbeResult(
                            success=True,
                            tls_version=None,
                            cipher_name=None,
                            cipher_bits=None,
                            cert_pem=None,
                            cert_sha256=None,
                            response_hex=response.hex() if response else None,
                            metadata={"rdp_security": "standard"},
                            error=None,
                        )
                    last_error = "rdp_no_negotiation"
                    continue
                sock.settimeout(config.timeout_seconds)
                tls_result = _tls_handshake_on_socket(sock, host, config)
                if tls_result.success:
                    metadata = {"rdp_response": response.hex()} if response else {}
                    if selected_protocol is not None:
                        metadata["selected_protocol"] = hex(selected_protocol)
                    metadata["requested_protocol"] = hex(requested_protocols)
                    return OtherServiceProbeResult(
                        success=True,
                        tls_version=tls_result.tls_version,
                        cipher_name=tls_result.cipher_name,
                        cipher_bits=tls_result.cipher_bits,
                        cert_pem=tls_result.cert_pem,
                        cert_sha256=tls_result.cert_sha256,
                        response_hex=tls_result.response_hex,
                        metadata=metadata,
                        error=None,
                    )
                last_error = tls_result.error or "rdp_no_response"
            except Exception as exc:
                last_error = str(exc)
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
            if time.time() > deadline:
                return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, "rdp_timeout")
            try:
                sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
            except OSError as exc:
                last_error = str(exc)
                continue
            sock.settimeout(config.timeout_seconds)
            try:
                sock.sendall(_rdp_basic_connection_request())
                sock.settimeout(response_timeout)
                response = _recv_with_retries(sock, 3)
                if _is_rdp_confirm(response):
                    return OtherServiceProbeResult(
                        success=True,
                        tls_version=None,
                        cipher_name=None,
                        cipher_bits=None,
                        cert_pem=None,
                        cert_sha256=None,
                        response_hex=response.hex() if response else None,
                        metadata={"rdp_security": "standard"},
                        error=None,
                    )
                last_error = "rdp_no_confirm"
            except Exception as exc:
                last_error = str(exc)
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
    return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, last_error or "rdp_no_response")


def _default_other_probe(host: str, port: int, config: OtherServicesConfig, service: str, protocol: str) -> OtherServiceProbeResult:
    if service == "dns":
        response = None
        version_response = None
        for _ in range(max(1, config.retries)):
            response = _udp_exchange(host, port, _dns_query_payload(), config.timeout_seconds)
            if response:
                break
        if response:
            for _ in range(max(1, config.retries)):
                version_response = _udp_exchange(host, port, _dns_version_query_payload(), config.timeout_seconds)
                if version_response:
                    break
        metadata = _parse_dns_flags(response) if response else {}
        if version_response:
            ascii_strings = _extract_ascii_strings(version_response)
            metadata["version_bind_ascii"] = ",".join(ascii_strings) if ascii_strings else ""
        return OtherServiceProbeResult(
            success=response is not None,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            cert_pem=None,
            cert_sha256=None,
            response_hex=response.hex() if response else None,
            metadata=metadata,
            error=None if response else "no_response",
        )
    if service == "snmp":
        response = None
        for _ in range(max(1, config.retries)):
            response = _udp_exchange(host, port, _snmp_get_payload(config.snmp_community), config.timeout_seconds)
            if response:
                break
        metadata = _parse_snmp_response(response) if response else {}
        if metadata.get("community"):
            metadata["community_public"] = "true" if metadata["community"] == "public" else "false"
        return OtherServiceProbeResult(
            success=response is not None,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            cert_pem=None,
            cert_sha256=None,
            response_hex=response.hex() if response else None,
            metadata=metadata,
            error=None if response else "no_response",
        )
    if service == "dot":
        return _tls_handshake(host, port, config)
    if service == "rdp":
        return _rdp_tls_probe(host, port, config)
    return OtherServiceProbeResult(False, None, None, None, None, None, None, {}, "unsupported_service")


DEFAULT_OTHER_SERVICE_MAP: Dict[Tuple[str, int], str] = {
    ("udp", 53): "dns",
    ("udp", 161): "snmp",
    ("tcp", 853): "dot",
    ("tcp", 3389): "rdp",
}


def analyze_other_services(
    target: Target,
    ports: Iterable[Tuple[str, int]],
    *,
    config: Optional[OtherServicesConfig] = None,
    probe: Optional[OtherServiceProbe] = None,
    extra_service_map: Optional[Dict[Tuple[str, int], str]] = None,
) -> OtherServicesReport:
    config = config or OtherServicesConfig()
    probe = probe or _default_other_probe

    report = OtherServicesReport(target=target)
    service_map = {**DEFAULT_OTHER_SERVICE_MAP}
    if extra_service_map:
        service_map.update(extra_service_map)

    ports_list = [item for item in ports if item in service_map]
    if not ports_list:
        return report

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(probe, str(target.value), port, config, service_map[(proto, port)], proto): (proto, port)
            for proto, port in ports_list
        }
        for future in as_completed(future_map):
            proto, port = future_map[future]
            service = service_map[(proto, port)]
            try:
                result = future.result()
            except Exception as exc:
                result = OtherServiceProbeResult(False, None, None, None, None, None, None, {}, str(exc))
            report.results.append(
                OtherServiceResult(
                    target=target,
                    service=service,
                    protocol=proto,
                    port=port,
                    success=result.success,
                    tls_version=result.tls_version,
                    cipher_name=result.cipher_name,
                    cipher_bits=result.cipher_bits,
                    cert_pem=result.cert_pem,
                    cert_sha256=result.cert_sha256,
                    response_hex=result.response_hex,
                    metadata=result.metadata,
                    error=result.error,
                )
            )
    return report


def analyze_other_services_from_scans(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    config: Optional[OtherServicesConfig] = None,
    probe: Optional[OtherServiceProbe] = None,
) -> Tuple[TcpScanReport, OtherServicesReport]:
    tcp_config = tcp_config or TcpScanConfig()
    config = config or OtherServicesConfig()
    scan_report = scan_tcp_ports(target, ports=[853, 3389], config=tcp_config)
    ports: List[Tuple[str, int]] = [("udp", 53), ("udp", 161)]
    ports += [("tcp", port) for port in scan_report.open_ports if port in (853, 3389)]
    report = analyze_other_services(target, ports, config=config, probe=probe)
    return scan_report, report
