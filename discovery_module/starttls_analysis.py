from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import socket
import ssl
import ipaddress
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports
from .target_parser import Target


StarttlsService = str
StarttlsProbe = Callable[[str, int, "StarttlsAnalysisConfig", StarttlsService], "StarttlsProbeResult"]

DEFAULT_STARTTLS_PORTS: Dict[int, StarttlsService] = {
    21: "ftp",
    25: "smtp",
    110: "pop3",
    143: "imap",
    389: "ldap",
    5222: "xmpp-c2s",
    5269: "xmpp-s2s",
    587: "smtp",
}


def _reverse_dns_name(host: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(host)[0]
    except Exception:
        return None


@dataclass
class StarttlsAnalysisConfig:
    timeout_seconds: float = 15.0       # generous default for multi-hop paths
    max_workers: int = 50
    sni: Optional[str] = None
    verify_cert: bool = False
    allow_legacy_tls: bool = True
    require_starttls_handshake: bool = True
    smtp_ehlo_domain: Optional[str] = None
    xmpp_domain: Optional[str] = None
    service_ports: Optional[Dict[int, StarttlsService]] = None


@dataclass(frozen=True)
class StarttlsProbeResult:
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    alpn: Optional[str]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    banner: Optional[str]
    error: Optional[str]


@dataclass(frozen=True)
class StarttlsAnalysisResult:
    target: Target
    port: int
    service: StarttlsService
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    alpn: Optional[str]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    banner: Optional[str]
    error: Optional[str]


@dataclass
class StarttlsAnalysisReport:
    target: Target
    results: List[StarttlsAnalysisResult] = field(default_factory=list)


def _recv_line(sock: socket.socket, timeout: float, max_bytes: int = 4096) -> Optional[str]:
    sock.settimeout(timeout)
    data = b""
    try:
        while b"\n" not in data and len(data) < max_bytes:
            chunk = sock.recv(256)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        return None
    if not data:
        return None
    line = data.split(b"\n", 1)[0].strip(b"\r")
    return line.decode("utf-8", errors="replace") if line else None


def _recv_until(sock: socket.socket, marker: bytes, timeout: float, max_bytes: int = 16384) -> bytes:
    sock.settimeout(timeout)
    data = b""
    try:
        while marker not in data and len(data) < max_bytes:
            chunk = sock.recv(512)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        return data
    return data


def _recv_bytes(sock: socket.socket, timeout: float, max_bytes: int = 4096) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(max_bytes)
    except socket.timeout:
        return b""


def _read_smtp_response(sock: socket.socket, timeout: float) -> tuple[Optional[str], List[str]]:
    lines: List[str] = []
    first_line: Optional[str] = None
    code: Optional[str] = None
    while True:
        line = _recv_line(sock, timeout)
        if line is None:
            break
        if first_line is None:
            first_line = line
            if len(line) >= 3 and line[:3].isdigit():
                code = line[:3]
        lines.append(line)
        if code and len(line) >= 4 and line.startswith(code) and line[3] == " ":
            break
        if not code:
            break
    return first_line, lines


def _send_line(sock: socket.socket, payload: str) -> None:
    sock.sendall(payload.encode("utf-8"))


def _tls_handshake(
    sock: socket.socket,
    host: str,
    *,
    sni: Optional[str],
    verify_cert: bool,
    allow_legacy_tls: bool,
) -> StarttlsProbeResult:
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
    if sni:
        server_hostname = sni
    else:
        try:
            ipaddress.ip_address(host)
            server_hostname = _reverse_dns_name(host)
        except ValueError:
            server_hostname = host
    try:
        with context.wrap_socket(
            sock,
            server_hostname=server_hostname,
            do_handshake_on_connect=False,
        ) as tls_sock:
            tls_sock.settimeout(sock.gettimeout() or 5.0)
            tls_sock.do_handshake()
            tls_version = tls_sock.version()
            cipher = tls_sock.cipher() or (None, None, None)
            alpn = tls_sock.selected_alpn_protocol()
            cert_der = tls_sock.getpeercert(binary_form=True)
            cert_pem = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else None
            cert_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
            return StarttlsProbeResult(
                success=True,
                tls_version=tls_version,
                cipher_name=cipher[0],
                cipher_bits=cipher[2],
                alpn=alpn,
                cert_pem=cert_pem,
                cert_sha256=cert_sha256,
                banner=None,
                error=None,
            )
    except Exception as exc:
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=None,
            error=str(exc),
        )


def _with_banner(result: StarttlsProbeResult, banner: Optional[str]) -> StarttlsProbeResult:
    return StarttlsProbeResult(
        success=result.success,
        tls_version=result.tls_version,
        cipher_name=result.cipher_name,
        cipher_bits=result.cipher_bits,
        alpn=result.alpn,
        cert_pem=result.cert_pem,
        cert_sha256=result.cert_sha256,
        banner=banner,
        error=result.error,
    )


def _smtp_starttls(sock: socket.socket, config: StarttlsAnalysisConfig, host: str) -> StarttlsProbeResult:
    banner, _ = _read_smtp_response(sock, config.timeout_seconds)
    ehlo_domain = config.smtp_ehlo_domain or _reverse_dns_name(host) or host
    _send_line(sock, f"EHLO {ehlo_domain}\r\n")
    _, ehlo_lines = _read_smtp_response(sock, config.timeout_seconds)
    if not ehlo_lines:
        _send_line(sock, f"HELO {ehlo_domain}\r\n")
        _, helo_lines = _read_smtp_response(sock, config.timeout_seconds)
        if not helo_lines:
            return StarttlsProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                banner=banner,
                error="smtp_ehlo_failed",
            )
    _send_line(sock, "STARTTLS\r\n")
    response, _ = _read_smtp_response(sock, config.timeout_seconds)
    if not response or not response.startswith("220"):
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=banner,
            error=f"smtp_starttls_failed: {response or ''}",
        )
    result = _tls_handshake(
        sock,
        host,
        sni=config.sni,
        verify_cert=config.verify_cert,
        allow_legacy_tls=config.allow_legacy_tls,
    )
    return _with_banner(result, banner)


def _imap_starttls(sock: socket.socket, config: StarttlsAnalysisConfig, host: str) -> StarttlsProbeResult:
    banner = _recv_line(sock, config.timeout_seconds)
    _send_line(sock, "a0 CAPABILITY\r\n")
    for _ in range(5):
        line = _recv_line(sock, config.timeout_seconds)
        if not line:
            break
        if line.startswith("a0 "):
            break
    _send_line(sock, "a1 STARTTLS\r\n")
    response = None
    for _ in range(5):
        line = _recv_line(sock, config.timeout_seconds)
        if not line:
            break
        if line.startswith("a1 "):
            response = line
            break
    if not response or "OK" not in response.upper():
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=banner,
            error=f"imap_starttls_failed: {response or ''}",
        )
    result = _tls_handshake(
        sock,
        host,
        sni=config.sni,
        verify_cert=config.verify_cert,
        allow_legacy_tls=config.allow_legacy_tls,
    )
    return _with_banner(result, banner)


def _pop3_starttls(sock: socket.socket, config: StarttlsAnalysisConfig, host: str) -> StarttlsProbeResult:
    banner = _recv_line(sock, config.timeout_seconds)
    _send_line(sock, "CAPA\r\n")
    _recv_until(sock, b"\r\n.\r\n", config.timeout_seconds)
    _send_line(sock, "STLS\r\n")
    response = _recv_line(sock, config.timeout_seconds)
    if not response or not response.startswith("+OK"):
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=banner,
            error=f"pop3_starttls_failed: {response or ''}",
        )
    result = _tls_handshake(
        sock,
        host,
        sni=config.sni,
        verify_cert=config.verify_cert,
        allow_legacy_tls=config.allow_legacy_tls,
    )
    return _with_banner(result, banner)


def _ftp_starttls(sock: socket.socket, config: StarttlsAnalysisConfig, host: str) -> StarttlsProbeResult:
    banner = _recv_line(sock, config.timeout_seconds)
    _send_line(sock, "AUTH TLS\r\n")
    response = _recv_line(sock, config.timeout_seconds)
    if response is None:
        data = _recv_bytes(sock, config.timeout_seconds)
        response = data.decode("utf-8", errors="replace") if data else None
    if not response or not (response.startswith("234") or response.startswith("334")):
        _send_line(sock, "AUTH SSL\r\n")
        response = _recv_line(sock, config.timeout_seconds)
        if response is None:
            data = _recv_bytes(sock, config.timeout_seconds)
            response = data.decode("utf-8", errors="replace") if data else None
        if response and (response.startswith("234") or response.startswith("334")):
            result = _tls_handshake(
                sock,
                host,
                sni=config.sni,
                verify_cert=config.verify_cert,
                allow_legacy_tls=config.allow_legacy_tls,
            )
            return _with_banner(result, banner)
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=banner,
            error=f"ftp_auth_tls_failed: {response or ''}",
        )
    result = _tls_handshake(
        sock,
        host,
        sni=config.sni,
        verify_cert=config.verify_cert,
        allow_legacy_tls=config.allow_legacy_tls,
    )
    return _with_banner(result, banner)


def _ldap_starttls_request() -> bytes:
    oid = b"1.3.6.1.4.1.1466.20037"
    oid_len = len(oid)
    ext_req = b"\x77" + bytes([2 + oid_len]) + b"\x80" + bytes([oid_len]) + oid
    message = b"\x02\x01\x01" + ext_req
    return b"\x30" + bytes([len(message)]) + message


def _ldap_starttls(sock: socket.socket, config: StarttlsAnalysisConfig, host: str) -> StarttlsProbeResult:
    sock.sendall(_ldap_starttls_request())
    response = _recv_bytes(sock, config.timeout_seconds)
    if b"\x78" not in response or b"\x0a\x01\x00" not in response:
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=None,
            error="ldap_starttls_failed",
        )
    result = _tls_handshake(
        sock,
        host,
        sni=config.sni,
        verify_cert=config.verify_cert,
        allow_legacy_tls=config.allow_legacy_tls,
    )
    return result


def _xmpp_starttls(sock: socket.socket, config: StarttlsAnalysisConfig, host: str, service: StarttlsService) -> StarttlsProbeResult:
    domain = config.xmpp_domain or _reverse_dns_name(host) or host
    stream_ns = "jabber:server" if service == "xmpp-s2s" else "jabber:client"
    stream = (
        f"<stream:stream to='{domain}' xmlns='{stream_ns}' "
        "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
    )
    _send_line(sock, stream + "\r\n")
    data = _recv_until(sock, b"</stream:features>", config.timeout_seconds)
    if b"starttls" not in data.lower():
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=None,
            error="xmpp_starttls_not_offered",
        )
    _send_line(sock, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    proceed = _recv_until(sock, b"proceed", config.timeout_seconds)
    if b"proceed" not in proceed.lower():
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=None,
            error="xmpp_starttls_failed",
        )
    return _tls_handshake(
        sock,
        host,
        sni=config.sni,
        verify_cert=config.verify_cert,
        allow_legacy_tls=config.allow_legacy_tls,
    )


def _default_starttls_probe(
    host: str,
    port: int,
    config: StarttlsAnalysisConfig,
    service: StarttlsService,
) -> StarttlsProbeResult:
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
        sock.settimeout(config.timeout_seconds)
        if service == "smtp":
            result = _smtp_starttls(sock, config, host)
        elif service == "imap":
            result = _imap_starttls(sock, config, host)
        elif service == "pop3":
            result = _pop3_starttls(sock, config, host)
        elif service == "ftp":
            result = _ftp_starttls(sock, config, host)
        elif service == "ldap":
            result = _ldap_starttls(sock, config, host)
        elif service in {"xmpp-c2s", "xmpp-s2s"}:
            result = _xmpp_starttls(sock, config, host, service)
        else:
            return StarttlsProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                banner=None,
                error=f"unsupported_service:{service}",
            )
        if result.success:
            return result
        fallback = _openssl_starttls_probe(host, port, config, service)
        return fallback or result
    except Exception as exc:
        fallback = _openssl_starttls_probe(host, port, config, service)
        if fallback:
            return fallback
        return StarttlsProbeResult(
            success=False,
            tls_version=None,
            cipher_name=None,
            cipher_bits=None,
            alpn=None,
            cert_pem=None,
            cert_sha256=None,
            banner=None,
            error=str(exc),
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _openssl_starttls_probe(
    host: str,
    port: int,
    config: StarttlsAnalysisConfig,
    service: StarttlsService,
) -> Optional[StarttlsProbeResult]:
    if not shutil.which("openssl"):
        return None
    proto_map = {
        "smtp": "smtp",
        "imap": "imap",
        "pop3": "pop3",
        "ftp": "ftp",
        "ldap": "ldap",
        "xmpp-c2s": "xmpp",
        "xmpp-s2s": "xmpp-server",
    }
    proto = proto_map.get(service)
    if not proto:
        return None
    cmd = ["openssl", "s_client", "-starttls", proto, "-connect", f"{host}:{port}", "-brief"]
    if config.sni:
        cmd.extend(["-servername", config.sni])
    if proto.startswith("xmpp"):
        xmpp_host = config.xmpp_domain or host
        cmd.extend(["-xmpphost", xmpp_host])
    if config.allow_legacy_tls:
        cmd.extend(["-cipher", "DEFAULT:@SECLEVEL=1"])
    try:
        result = subprocess.run(
            cmd,
            input=b"",
            capture_output=True,
            timeout=config.timeout_seconds,
            check=False,
        )
    except Exception:
        return None
    output = (result.stdout or b"") + (result.stderr or b"")
    text = output.decode("utf-8", errors="replace")
    match_proto = re.search(r"Protocol\s*:?\s*(\S+)", text)
    match_cipher = re.search(r"Cipher\s*:?\s*(\S+)", text)
    if not match_proto or not match_cipher:
        return None
    tls_version = match_proto.group(1)
    cipher_name = match_cipher.group(1)
    pem_match = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        text,
        re.S,
    )
    cert_pem = pem_match.group(0) if pem_match else None
    cert_sha256 = None
    if cert_pem:
        cert_sha256 = hashlib.sha256(cert_pem.encode("utf-8")).hexdigest()
    return StarttlsProbeResult(
        success=True,
        tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_bits=None,
        alpn=None,
        cert_pem=cert_pem,
        cert_sha256=cert_sha256,
        banner=None,
        error=None,
    )


def analyze_starttls_services(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[StarttlsAnalysisConfig] = None,
    probe: Optional[StarttlsProbe] = None,
    service_ports: Optional[Dict[int, StarttlsService]] = None,
) -> StarttlsAnalysisReport:
    config = config or StarttlsAnalysisConfig()
    probe = probe or _default_starttls_probe
    service_ports = service_ports or config.service_ports or DEFAULT_STARTTLS_PORTS

    report = StarttlsAnalysisReport(target=target)
    ports_list = [port for port in ports if port in service_ports]
    if not ports_list:
        return report

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(
                probe,
                str(target.value),
                port,
                config,
                service_ports[port],
            ): port
            for port in ports_list
        }
        for future in as_completed(future_map):
            port = future_map[future]
            result = future.result()
            report.results.append(
                StarttlsAnalysisResult(
                    target=target,
                    port=port,
                    service=service_ports[port],
                    success=result.success,
                    tls_version=result.tls_version,
                    cipher_name=result.cipher_name,
                    cipher_bits=result.cipher_bits,
                    alpn=result.alpn,
                    cert_pem=result.cert_pem,
                    cert_sha256=result.cert_sha256,
                    banner=result.banner,
                    error=result.error,
                )
            )

    return report


def analyze_starttls_from_tcp_scan(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    analysis_config: Optional[StarttlsAnalysisConfig] = None,
    connector: Optional[Callable[[str, int, float], bool]] = None,
    probe: Optional[StarttlsProbe] = None,
) -> tuple[TcpScanReport, StarttlsAnalysisReport]:
    tcp_config = tcp_config or TcpScanConfig()
    analysis_config = analysis_config or StarttlsAnalysisConfig()
    scan_report = scan_tcp_ports(target, config=tcp_config, connector=connector)
    analysis_report = analyze_starttls_services(
        target,
        scan_report.open_ports,
        config=analysis_config,
        probe=probe,
    )
    if analysis_config.require_starttls_handshake:
        analysis_report.results = [result for result in analysis_report.results if result.success]
    return scan_report, analysis_report
