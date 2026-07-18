from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import ipaddress
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports
from .target_parser import Target


DatabaseCryptoService = str
DatabaseCryptoProbe = Callable[[str, int, "DatabaseCryptoAnalysisConfig", DatabaseCryptoService], "DatabaseCryptoProbeResult"]

DEFAULT_DB_CRYPTO_PORTS: Dict[int, DatabaseCryptoService] = {
    5432: "postgresql",
    3306: "mysql",
    1433: "mssql",
    27017: "mongodb",
    6379: "redis",
}


@dataclass
class DatabaseCryptoAnalysisConfig:
    timeout_seconds: float = 5.0
    max_workers: int = 30
    sni: Optional[str] = None
    verify_cert: bool = False
    allow_legacy_tls: bool = True
    require_tls_handshake: bool = True
    service_ports: Optional[Dict[int, DatabaseCryptoService]] = None


@dataclass(frozen=True)
class DatabaseCryptoProbeResult:
    success: bool
    supports_tls: Optional[bool]
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    alpn: Optional[str]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    sni: Optional[str]
    banner: Optional[str]
    error: Optional[str]


@dataclass(frozen=True)
class DatabaseCryptoAnalysisResult:
    target: Target
    port: int
    service: DatabaseCryptoService
    success: bool
    supports_tls: Optional[bool]
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    alpn: Optional[str]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    sni: Optional[str]
    banner: Optional[str]
    error: Optional[str]


@dataclass
class DatabaseCryptoAnalysisReport:
    target: Target
    results: List[DatabaseCryptoAnalysisResult] = field(default_factory=list)


def _reverse_dns_name(host: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(host)[0]
    except Exception:
        return None


def _create_tls_context(verify_cert: bool, allow_legacy_tls: bool) -> ssl.SSLContext:
    context = ssl.create_default_context() if verify_cert else ssl._create_unverified_context()
    if allow_legacy_tls and hasattr(ssl, "TLSVersion"):
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
        except Exception:
            pass
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=1")
        except Exception:
            pass
    return context


def _select_sni(host: str, override: Optional[str]) -> Optional[str]:
    if override:
        return override
    try:
        ipaddress.ip_address(host)
        return _reverse_dns_name(host)
    except ValueError:
        return host


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _recv_some(sock: socket.socket, max_bytes: int) -> bytes:
    try:
        return sock.recv(max_bytes)
    except socket.timeout:
        return b""


def _tls_handshake(
    sock: socket.socket,
    host: str,
    *,
    sni: Optional[str],
    verify_cert: bool,
    allow_legacy_tls: bool,
    banner: Optional[str] = None,
) -> DatabaseCryptoProbeResult:
    context = _create_tls_context(verify_cert, allow_legacy_tls)
    server_hostname = _select_sni(host, sni)
    try:
        with context.wrap_socket(sock, server_hostname=server_hostname, do_handshake_on_connect=False) as tls_sock:
            tls_sock.settimeout(sock.gettimeout() or 5.0)
            tls_sock.do_handshake()
            tls_version = tls_sock.version()
            cipher = tls_sock.cipher() or (None, None, None)
            alpn = tls_sock.selected_alpn_protocol()
            cert_der = tls_sock.getpeercert(binary_form=True)
            cert_pem = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else None
            cert_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
            return DatabaseCryptoProbeResult(
                success=True,
                supports_tls=True,
                tls_version=tls_version,
                cipher_name=cipher[0],
                cipher_bits=cipher[2],
                alpn=alpn,
                cert_pem=cert_pem,
                cert_sha256=cert_sha256,
                sni=server_hostname,
                banner=banner,
                error=None,
            )
    except Exception as exc:
        return DatabaseCryptoProbeResult(
            success=False,
            supports_tls=True,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            sni=server_hostname,
            banner=banner,
            error=str(exc),
        )


def _postgres_starttls(
    host: str,
    port: int,
    config: DatabaseCryptoAnalysisConfig,
) -> DatabaseCryptoProbeResult:
    sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
    sock.settimeout(config.timeout_seconds)
    try:
        payload = struct.pack("!ii", 8, 80877103)
        sock.sendall(payload)
        response = _recv_exact(sock, 1)
        if response == b"S":
            return _tls_handshake(
                sock,
                host,
                sni=config.sni,
                verify_cert=config.verify_cert,
                allow_legacy_tls=config.allow_legacy_tls,
            )
        if response == b"N":
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=None,
                error="tls_not_supported",
            )
        return DatabaseCryptoProbeResult(
            success=False,
            supports_tls=None,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            sni=_select_sni(host, config.sni),
            banner=None,
            error="unexpected_postgres_response",
        )
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _read_mysql_packet(sock: socket.socket) -> Tuple[int, bytes]:
    header = _recv_exact(sock, 4)
    if len(header) < 4:
        return 0, b""
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    seq = header[3]
    payload = _recv_exact(sock, length)
    return seq, payload


def _send_mysql_packet(sock: socket.socket, payload: bytes, sequence: int) -> None:
    length = len(payload)
    header = bytes([length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF, sequence & 0xFF])
    sock.sendall(header + payload)


def _parse_mysql_error(payload: bytes) -> Optional[str]:
    """Extract human-readable error from a MySQL ERR packet (first byte 0xFF)."""
    if len(payload) < 3:
        return None
    err_code = payload[1] | (payload[2] << 8)
    msg = payload[3:].decode("utf-8", errors="replace").strip()
    return f"mysql_error:{err_code}:{msg}"


def _parse_mysql_server_version(payload: bytes) -> Optional[str]:
    """Extract the server version string from a MySQL handshake greeting."""
    if not payload or payload[0] == 0xFF:
        return None
    try:
        end = payload.index(0x00, 1)
        return payload[1:end].decode("utf-8", errors="replace")
    except (ValueError, IndexError):
        return None


def _parse_mysql_capabilities(payload: bytes) -> int:
    if not payload:
        return 0
    pos = 0
    protocol = payload[pos]
    if protocol == 0xFF:
        return -1  # error packet – caller should use _parse_mysql_error()
    pos += 1
    try:
        end = payload.index(0x00, pos)
    except ValueError:
        return 0
    pos = end + 1
    if len(payload) < pos + 4:
        return 0
    pos += 4
    if len(payload) < pos + 8:
        return 0
    pos += 8
    if len(payload) < pos + 1:
        return 0
    pos += 1
    if len(payload) < pos + 2:
        return 0
    cap_low = struct.unpack("<H", payload[pos : pos + 2])[0]
    pos += 2
    if len(payload) < pos + 1 + 2 + 2:
        return cap_low
    pos += 1
    pos += 2
    cap_high = struct.unpack("<H", payload[pos : pos + 2])[0]
    return cap_low | (cap_high << 16)


def _mysql_starttls(host: str, port: int, config: DatabaseCryptoAnalysisConfig) -> DatabaseCryptoProbeResult:
    sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
    sock.settimeout(config.timeout_seconds)
    try:
        seq, payload = _read_mysql_packet(sock)
        capabilities = _parse_mysql_capabilities(payload)
        mysql_banner = _parse_mysql_server_version(payload)

        # MySQL sent an ERR packet (e.g. host not allowed) – cannot determine TLS
        if capabilities == -1:
            err_msg = _parse_mysql_error(payload) or "mysql_error_packet"
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=None,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=None,
                error=err_msg,
            )

        client_ssl_flag = 0x0800
        if not (capabilities & client_ssl_flag):
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=mysql_banner,
                error="tls_not_supported",
            )
        ssl_payload = struct.pack("<IIB23s", capabilities | client_ssl_flag, 0x01000000, 33, b"\x00" * 23)
        _send_mysql_packet(sock, ssl_payload, sequence=(seq + 1) & 0xFF)
        return _tls_handshake(
            sock,
            host,
            sni=config.sni,
            verify_cert=config.verify_cert,
            allow_legacy_tls=config.allow_legacy_tls,
            banner=mysql_banner,
        )
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _tds_packet(payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack(">BBHhBB", 0x12, 0x01, length, 0, 1, 0
    )
    return header + payload


def _build_mssql_prelogin_payload() -> bytes:
    version_data = b"\x00\x00\x0a\x00\x00\x00"
    encryption_data = b"\x01"
    token_table_length = (5 * 2) + 1
    version_offset = token_table_length
    encryption_offset = token_table_length + len(version_data)
    token_table = (
        b"\x00" + struct.pack(">HH", version_offset, len(version_data))
        + b"\x01" + struct.pack(">HH", encryption_offset, len(encryption_data))
        + b"\xff"
    )
    return token_table + version_data + encryption_data


def _tds_recv_payload(sock: socket.socket) -> bytes:
    """Read one TDS packet from *sock* and return its payload (without 8-byte header)."""
    header = _recv_exact(sock, 8)
    if len(header) < 8:
        return b""
    length = struct.unpack(">H", header[2:4])[0]
    return _recv_exact(sock, max(0, length - 8))


def _tds_send_payload(sock: socket.socket, data: bytes) -> None:
    """Wrap *data* in a TDS PRELOGIN (0x12) packet and send."""
    sock.sendall(_tds_packet(data))


def _mssql_tds_tls_handshake(
    sock: socket.socket,
    host: str,
    config: DatabaseCryptoAnalysisConfig,
) -> DatabaseCryptoProbeResult:
    """Perform a TLS handshake wrapped inside TDS PRELOGIN packets (MemoryBIO)."""
    context = _create_tls_context(config.verify_cert, config.allow_legacy_tls)
    server_hostname = _select_sni(host, config.sni)
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    sslobj = context.wrap_bio(incoming, outgoing, server_side=False,
                              server_hostname=server_hostname)
    try:
        for _ in range(20):
            try:
                sslobj.do_handshake()
                break
            except ssl.SSLWantReadError:
                out_data = outgoing.read()
                if out_data:
                    _tds_send_payload(sock, out_data)
                tds_data = _tds_recv_payload(sock)
                if tds_data:
                    incoming.write(tds_data)
                elif not out_data:
                    break
        else:
            return DatabaseCryptoProbeResult(
                success=False, supports_tls=True,
                tls_version=None, cipher_name=None, cipher_bits=None,
                alpn=None, cert_pem=None, cert_sha256=None,
                sni=server_hostname, banner=None,
                error="mssql_tls_handshake_rounds_exhausted",
            )
        tls_version = sslobj.version()
        cipher = sslobj.cipher() or (None, None, None)
        cert_der = sslobj.getpeercert(binary_form=True)
        cert_pem = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else None
        cert_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
        return DatabaseCryptoProbeResult(
            success=True, supports_tls=True,
            tls_version=tls_version,
            cipher_name=cipher[0],
            cipher_bits=cipher[2],
            alpn=None,
            cert_pem=cert_pem,
            cert_sha256=cert_sha256,
            sni=server_hostname, banner=None, error=None,
        )
    except Exception as exc:
        return DatabaseCryptoProbeResult(
            success=False, supports_tls=True,
            tls_version=None, cipher_name=None, cipher_bits=None,
            alpn=None, cert_pem=None, cert_sha256=None,
            sni=server_hostname, banner=None, error=str(exc),
        )


def _mssql_starttls(host: str, port: int, config: DatabaseCryptoAnalysisConfig) -> DatabaseCryptoProbeResult:
    sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
    sock.settimeout(config.timeout_seconds)
    try:
        payload = _build_mssql_prelogin_payload()
        sock.sendall(_tds_packet(payload))
        header = _recv_exact(sock, 8)
        if len(header) < 8:
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=None,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=None,
                error="mssql_no_response",
            )
        length = struct.unpack(">H", header[2:4])[0]
        payload = _recv_exact(sock, max(0, length - 8))
        encryption = _parse_mssql_encryption(payload)
        if encryption in (0x01, 0x03):
            return _mssql_tds_tls_handshake(sock, host, config)
        if encryption in (0x00, 0x02):
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=None,
                error="tls_not_supported",
            )
        return DatabaseCryptoProbeResult(
            success=False,
            supports_tls=None,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            sni=_select_sni(host, config.sni),
            banner=None,
            error="mssql_unknown_encryption_state",
        )
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _parse_mssql_encryption(payload: bytes) -> Optional[int]:
    idx = 0
    while idx < len(payload):
        token = payload[idx]
        idx += 1
        if token == 0xFF:
            break
        if idx + 4 > len(payload):
            return None
        offset = struct.unpack(">H", payload[idx : idx + 2])[0]
        length = struct.unpack(">H", payload[idx + 2 : idx + 4])[0]
        idx += 4
        if token == 0x01:
            if offset + length <= len(payload) and length >= 1:
                return payload[offset]
            return None
    return None


def _direct_tls_probe(host: str, port: int, config: DatabaseCryptoAnalysisConfig) -> DatabaseCryptoProbeResult:
    sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
    sock.settimeout(config.timeout_seconds)
    try:
        return _tls_handshake(
            sock,
            host,
            sni=config.sni,
            verify_cert=config.verify_cert,
            allow_legacy_tls=config.allow_legacy_tls,
        )
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _redis_plaintext_probe(host: str, port: int, timeout: float) -> Optional[str]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        try:
            sock.sendall(b"PING\r\n")
            data = _recv_some(sock, 128)
        finally:
            sock.close()
    except Exception:
        return None
    if data.startswith(b"+PONG"):
        return data.decode("utf-8", errors="replace").strip()
    return None


def _mongodb_plaintext_probe(host: str, port: int, timeout: float) -> Optional[str]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        try:
            sock.sendall(b"\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00\x24\x00\x00\x00\x02\x69\x73\x4d\x61\x73\x74\x65\x72\x00\x05\x00\x00\x00\x74\x72\x75\x65\x00\x00")
            data = b""
            for _ in range(3):
                chunk = _recv_some(sock, 512)
                if chunk:
                    data += chunk
                    break
                time.sleep(0.1)
        finally:
            sock.close()
    except Exception:
        return None
    return data.decode("utf-8", errors="replace").strip() if data else None


def _default_db_crypto_probe(
    host: str,
    port: int,
    config: DatabaseCryptoAnalysisConfig,
    service: DatabaseCryptoService,
) -> DatabaseCryptoProbeResult:
    if service == "postgresql":
        return _postgres_starttls(host, port, config)
    if service == "mysql":
        return _mysql_starttls(host, port, config)
    if service == "mssql":
        return _mssql_starttls(host, port, config)
    if service == "mongodb":
        banner = _mongodb_plaintext_probe(host, port, config.timeout_seconds)
        if banner:
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=banner,
                error="plaintext_detected",
            )
        result = _direct_tls_probe(host, port, config)
        if result.success:
            return result
        error_text = (result.error or "").lower()
        if "unexpected_eof" in error_text or "eof occurred" in error_text:
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=None,
                error="plaintext_no_response",
            )
        return DatabaseCryptoProbeResult(
            success=False,
            supports_tls=None,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            sni=_select_sni(host, config.sni),
            banner=None,
            error=result.error or "tls_handshake_failed",
        )
    if service == "redis":
        banner = _redis_plaintext_probe(host, port, config.timeout_seconds)
        if banner:
            return DatabaseCryptoProbeResult(
                success=False,
                supports_tls=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                sni=_select_sni(host, config.sni),
                banner=banner,
                error="plaintext_detected",
            )
        result = _direct_tls_probe(host, port, config)
        if result.success:
            return result
        return DatabaseCryptoProbeResult(
            success=False,
            supports_tls=None,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            sni=_select_sni(host, config.sni),
            banner=None,
            error=result.error or "tls_handshake_failed",
        )
    return DatabaseCryptoProbeResult(
        success=False,
        supports_tls=None,
        tls_version=None,
        cipher_name=None,
        cipher_bits=None,
        alpn=None,
        cert_pem=None,
        cert_sha256=None,
        sni=_select_sni(host, config.sni),
        banner=None,
        error="unsupported_service",
    )


def analyze_db_crypto_services(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[DatabaseCryptoAnalysisConfig] = None,
    probe: Optional[DatabaseCryptoProbe] = None,
) -> DatabaseCryptoAnalysisReport:
    config = config or DatabaseCryptoAnalysisConfig()
    probe = probe or _default_db_crypto_probe
    service_ports = config.service_ports or DEFAULT_DB_CRYPTO_PORTS

    ports_list = [port for port in ports if port in service_ports]
    report = DatabaseCryptoAnalysisReport(target=target)
    if not ports_list:
        return report

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(probe, str(target.value), port, config, service_ports[port]): port
            for port in ports_list
        }
        for future in as_completed(future_map):
            port = future_map[future]
            service = service_ports[port]
            try:
                result = future.result()
            except Exception as exc:
                result = DatabaseCryptoProbeResult(
                    success=False,
                    supports_tls=None,
                    tls_version=None,
                    cipher_name=None,
                    cipher_bits=None,
                    alpn=None,
                    cert_pem=None,
                    cert_sha256=None,
                    sni=_select_sni(str(target.value), config.sni),
                    banner=None,
                    error=str(exc),
                )
            if config.require_tls_handshake and not result.success and result.supports_tls is True:
                continue
            report.results.append(
                DatabaseCryptoAnalysisResult(
                    target=target,
                    port=port,
                    service=service,
                    success=result.success,
                    supports_tls=result.supports_tls,
                    tls_version=result.tls_version,
                    cipher_name=result.cipher_name,
                    cipher_bits=result.cipher_bits,
                    alpn=result.alpn,
                    cert_pem=result.cert_pem,
                    cert_sha256=result.cert_sha256,
                    sni=result.sni,
                    banner=result.banner,
                    error=result.error,
                )
            )
    return report


def analyze_db_crypto_from_tcp_scan(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    analysis_config: Optional[DatabaseCryptoAnalysisConfig] = None,
    probe: Optional[DatabaseCryptoProbe] = None,
) -> Tuple[TcpScanReport, DatabaseCryptoAnalysisReport]:
    tcp_config = tcp_config or TcpScanConfig()
    scan_report = scan_tcp_ports(target, config=tcp_config)
    analysis_report = analyze_db_crypto_services(
        target,
        scan_report.open_ports,
        config=analysis_config,
        probe=probe,
    )
    return scan_report, analysis_report
