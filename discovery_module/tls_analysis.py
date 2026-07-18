from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import logging
import socket
import ssl
import ipaddress
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional, Sequence

from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports
from .target_parser import Target

log = logging.getLogger(__name__)

TlsProbe = Callable[[str, int, float, Optional[str], bool, bool], "TlsProbeResult"]


def _reverse_dns_name(host: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(host)[0]
    except Exception:
        return None


@dataclass
class TlsAnalysisConfig:
    timeout_seconds: float = 15.0       # generous default for multi-hop paths
    max_workers: int = 50
    sni: Optional[str] = None
    verify_cert: bool = False
    allow_legacy_tls: bool = True
    require_tls_handshake: bool = True
    enumerate_ciphers: bool = True
    max_ciphers_per_version: int = 50
    enum_timeout_seconds: float = 10.0  # per-probe timeout during cipher enumeration
    enum_max_workers: int = 4           # parallel ports during enumeration
    on_progress: Optional[Callable[[str], None]] = None  # activity callback


@dataclass(frozen=True)
class TlsProbeResult:
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    alpn: Optional[str]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    error: Optional[str]


@dataclass(frozen=True)
class TlsAnalysisResult:
    target: Target
    port: int
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    alpn: Optional[str]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    error: Optional[str]


@dataclass
class TlsAnalysisReport:
    target: Target
    results: List[TlsAnalysisResult] = field(default_factory=list)


def _default_tls_probe(
    host: str,
    port: int,
    timeout: float,
    sni: Optional[str],
    verify_cert: bool,
    allow_legacy_tls: bool,
) -> TlsProbeResult:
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
        attempt_order = [server_hostname, None]
    else:
        try:
            ipaddress.ip_address(host)
            resolved = _reverse_dns_name(host)
            if resolved:
                server_hostname = resolved
                attempt_order = [resolved, host, None]
            else:
                server_hostname = host
                attempt_order = [host, None]
        except ValueError:
            server_hostname = host
            attempt_order = [host, None]

    def _attempt_tls(handshake_hostname: Optional[str]) -> TlsProbeResult:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            with context.wrap_socket(
                sock,
                server_hostname=handshake_hostname,
                do_handshake_on_connect=False,
            ) as tls_sock:
                tls_sock.settimeout(timeout)
                tls_sock.do_handshake()
                tls_version = tls_sock.version()
                cipher = tls_sock.cipher() or (None, None, None)
                alpn = tls_sock.selected_alpn_protocol()
                cert_der = tls_sock.getpeercert(binary_form=True)
                cert_pem = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else None
                cert_sha256 = (
                    hashlib.sha256(cert_der).hexdigest() if cert_der else None
                )
                return TlsProbeResult(
                    success=True,
                    tls_version=tls_version,
                    cipher_name=cipher[0],
                    cipher_bits=cipher[2],
                    alpn=alpn,
                    cert_pem=cert_pem,
                    cert_sha256=cert_sha256,
                    error=None,
                )
        except Exception as exc:
            return TlsProbeResult(
                success=False,
                tls_version=None,
                cipher_name=None,
                cipher_bits=None,
                alpn=None,
                cert_pem=None,
                cert_sha256=None,
                error=str(exc),
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    last_result: Optional[TlsProbeResult] = None
    for handshake_hostname in attempt_order:
        result = _attempt_tls(handshake_hostname)
        last_result = result
        if result.success:
            return result
        if "timed out" not in (result.error or ""):
            break
    openssl_result = _openssl_tls_probe(
        host,
        port,
        timeout,
        sni,
        allow_legacy_tls,
    )
    if openssl_result:
        return openssl_result
    return last_result or TlsProbeResult(
        success=False,
        tls_version=None,
        cipher_name=None,
        cipher_bits=None,
        alpn=None,
        cert_pem=None,
        cert_sha256=None,
        error="tls_handshake_failed",
    )


def _openssl_tls_probe(
    host: str,
    port: int,
    timeout: float,
    sni: Optional[str],
    allow_legacy_tls: bool,
) -> Optional[TlsProbeResult]:
    if not shutil.which("openssl"):
        return None

    def run_openssl(extra_args: List[str]) -> Optional[TlsProbeResult]:
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-brief"]
        if sni:
            cmd.extend(["-servername", sni])
        if allow_legacy_tls:
            cmd.extend(["-cipher", "DEFAULT:@SECLEVEL=1"])
        cmd.extend(extra_args)
        try:
            result = subprocess.run(
                cmd,
                input=b"",
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except Exception:
            return None

        output = (result.stdout or b"") + (result.stderr or b"")
        text = output.decode("utf-8", errors="replace")
        match_proto = re.search(r"Protocol\s*:\s*(\S+)", text)
        match_cipher = re.search(r"Cipher\s*:\s*(\S+)", text)
        if not match_cipher:
            match_cipher = re.search(r"Cipher\s+is\s+(\S+)", text)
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
            try:
                der = ssl.PEM_cert_to_DER_cert(cert_pem)
                cert_sha256 = hashlib.sha256(der).hexdigest()
            except Exception:
                cert_sha256 = hashlib.sha256(cert_pem.encode("utf-8")).hexdigest()
        return TlsProbeResult(
            success=True,
            tls_version=tls_version,
            cipher_name=cipher_name,
            cipher_bits=None,
            alpn=None,
            cert_pem=cert_pem,
            cert_sha256=cert_sha256,
            error=None,
        )

    # Try default, then TLSv1 fallback if legacy allowed
    result = run_openssl([])
    if result:
        return result
    if allow_legacy_tls:
        return run_openssl(["-tls1"])
    return None


# ---------------------------------------------------------------------------
# TLS Cipher Enumeration — discover ALL supported cipher suites per version
# ---------------------------------------------------------------------------

# Map TLS version string → openssl flag to force that specific version.
_TLS_VERSION_FLAGS: List[tuple[str, List[str]]] = [
    ("TLSv1",   ["-tls1"]),
    ("TLSv1.1", ["-tls1_1"]),
    ("TLSv1.2", ["-tls1_2"]),
    ("TLSv1.3", ["-tls1_3"]),
]


def _openssl_single_cipher_probe(
    host: str,
    port: int,
    timeout: float,
    sni: Optional[str],
    version_flags: List[str],
    cipher_string: str,
    is_tls13: bool,
) -> Optional[TlsProbeResult]:
    """Try a single openssl connection with a specific cipher string and version."""
    if not shutil.which("openssl"):
        return None

    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"]
    if sni:
        cmd.extend(["-servername", sni])
    cmd.extend(version_flags)
    if is_tls13:
        cmd.extend(["-ciphersuites", cipher_string])
    else:
        cmd.extend(["-cipher", cipher_string])

    try:
        result = subprocess.run(
            cmd,
            input=b"",
            capture_output=True,
            timeout=timeout + 2,
            check=False,
        )
    except Exception:
        return None

    output = (result.stdout or b"") + (result.stderr or b"")
    text = output.decode("utf-8", errors="replace")

    # Check for handshake failure
    if "handshake failure" in text.lower() or "no ciphers available" in text.lower():
        return None
    if "ssl_error" in text.lower() and "wrong version" in text.lower():
        return None
    if result.returncode != 0 and "BEGIN CERTIFICATE" not in text:
        return None

    match_proto = re.search(r"Protocol\s*:\s*(TLS\S+|SSL\S+)", text)
    match_cipher = re.search(r"Cipher\s*:\s*(\S+)", text)
    # Fallback: "Cipher is <name>" format (older openssl summary line)
    if not match_cipher:
        match_cipher = re.search(r"Cipher\s+is\s+(\S+)", text)
    if not match_proto or not match_cipher:
        return None
    cipher_name = match_cipher.group(1)
    if cipher_name in ("0000", "(NONE)"):
        return None

    tls_version = match_proto.group(1)
    match_bits = re.search(r"Server Temp Key:.*?(\d+)\s*bit", text)
    cipher_bits = int(match_bits.group(1)) if match_bits else None

    pem_match = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        text,
        re.S,
    )
    cert_pem = pem_match.group(0) if pem_match else None
    cert_sha256 = None
    if cert_pem:
        try:
            der = ssl.PEM_cert_to_DER_cert(cert_pem)
            cert_sha256 = hashlib.sha256(der).hexdigest()
        except Exception:
            cert_sha256 = hashlib.sha256(cert_pem.encode()).hexdigest()

    return TlsProbeResult(
        success=True,
        tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        alpn=None,
        cert_pem=cert_pem,
        cert_sha256=cert_sha256,
        error=None,
    )


def _get_openssl_ciphers(version_flags: List[str], is_tls13: bool) -> List[str]:
    """Query openssl for the list of cipher names available for a version."""
    if not shutil.which("openssl"):
        return []
    if is_tls13:
        cmd = ["openssl", "ciphers", "-tls1_3", "-s"]
    else:
        cmd = ["openssl", "ciphers", "-s"] + version_flags + ["ALL:eNULL:@SECLEVEL=0"]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=5, check=False)
        text = result.stdout.decode("utf-8", errors="replace").strip()
        if not text:
            return []
        return [c for c in text.split(":") if c and c != "(NONE)"]
    except Exception:
        return []


def _enumerate_ciphers_for_port(
    host: str,
    port: int,
    config: TlsAnalysisConfig,
    initial_result: Optional[TlsProbeResult],
) -> List[TlsProbeResult]:
    """Enumerate all supported TLS cipher suites on a given port.

    For each TLS version (1.0, 1.1, 1.2, 1.3) we iteratively connect,
    discover the negotiated cipher, then exclude it and repeat — until
    the server rejects or we hit the per-version limit.  This produces
    one :class:`TlsProbeResult` per (version, cipher) pair.
    """
    _progress = config.on_progress  # activity callback (may be None)
    results: List[TlsProbeResult] = []
    seen_ciphers: set[tuple[str, str]] = set()  # (version, cipher)

    # If we already have an initial result, record it
    if initial_result and initial_result.success:
        key = (initial_result.tls_version or "", initial_result.cipher_name or "")
        seen_ciphers.add(key)
        results.append(initial_result)

    sni = config.sni
    timeout = config.enum_timeout_seconds  # shorter timeout for enumeration

    for version_label, version_flags in _TLS_VERSION_FLAGS:
        # Cooperative timeout check before starting a new TLS version
        if _progress:
            _progress(f"version-start {host}:{port} {version_label}")
        is_tls13 = (version_label == "TLSv1.3")

        # For TLS 1.2 and below, we iterate by building an exclude list.
        # For TLS 1.3, we iterate over the small set of known suites.
        if is_tls13:
            known_tls13 = _get_openssl_ciphers(version_flags, is_tls13=True)
            if not known_tls13:
                # Fallback: standard TLS 1.3 suites
                known_tls13 = [
                    "TLS_AES_256_GCM_SHA384",
                    "TLS_AES_128_GCM_SHA256",
                    "TLS_CHACHA20_POLY1305_SHA256",
                    "TLS_AES_128_CCM_SHA256",
                    "TLS_AES_128_CCM_8_SHA256",
                ]
            for cipher in known_tls13:
                key = (version_label, cipher)
                if key in seen_ciphers:
                    continue
                probe_result = _openssl_single_cipher_probe(
                    host, port, timeout, sni, version_flags, cipher, is_tls13=True,
                )
                if _progress:
                    _progress(f"tls13-probe {host}:{port} {cipher}")
                if probe_result and probe_result.success:
                    seen_ciphers.add(key)
                    # Normalize version to our label
                    if probe_result.cipher_name:
                        actual_key = (probe_result.tls_version or version_label,
                                      probe_result.cipher_name)
                        seen_ciphers.add(actual_key)
                    results.append(probe_result)
        else:
            # TLS 1.0/1.1/1.2: iterative exclusion
            excluded: List[str] = []
            for _ in range(config.max_ciphers_per_version):
                if excluded:
                    cipher_string = "ALL:eNULL:@SECLEVEL=0:!" + ":!".join(excluded)
                else:
                    cipher_string = "ALL:eNULL:@SECLEVEL=0"

                probe_result = _openssl_single_cipher_probe(
                    host, port, timeout, sni, version_flags,
                    cipher_string, is_tls13=False,
                )
                if _progress:
                    _progress(f"cipher-probe {host}:{port} {version_label}")
                if not probe_result or not probe_result.success:
                    break
                cipher_name = probe_result.cipher_name
                if not cipher_name:
                    break
                key = (probe_result.tls_version or version_label, cipher_name)
                if key in seen_ciphers:
                    # Avoid infinite loop if server keeps returning same cipher
                    excluded.append(cipher_name)
                    continue
                seen_ciphers.add(key)
                results.append(probe_result)
                excluded.append(cipher_name)

        if _progress:
            _progress(f"version-done {host}:{port} {version_label} found={len(results)}")

    return results


def analyze_tls_services(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[TlsAnalysisConfig] = None,
    probe: Optional[TlsProbe] = None,
) -> TlsAnalysisReport:
    config = config or TlsAnalysisConfig()
    probe = probe or _default_tls_probe
    _progress = config.on_progress  # activity callback

    report = TlsAnalysisReport(target=target)
    ports_list = list(ports)
    if not ports_list:
        return report

    host = str(target.value)

    # Phase 1 — initial probes (one per port, in parallel)
    initial_probes: dict[int, TlsProbeResult] = {}
    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(
                probe,
                host,
                port,
                config.timeout_seconds,
                config.sni,
                config.verify_cert,
                config.allow_legacy_tls,
            ): port
            for port in ports_list
        }
        for future in as_completed(future_map):
            port = future_map[future]
            initial_probes[port] = future.result()
            if _progress:
                _progress(f"initial-probe {host}:{port}")

    # Phase 2 — cipher enumeration (when enabled)
    if config.enumerate_ciphers:
        # Separate failed ports (immediate) from enumerable ports
        enum_ports: list[int] = []
        for port in ports_list:
            initial = initial_probes.get(port)
            if initial and not initial.success:
                # Port didn't do TLS at all — keep the failure result
                report.results.append(
                    TlsAnalysisResult(
                        target=target, port=port,
                        success=False, tls_version=None,
                        cipher_name=None, cipher_bits=None,
                        alpn=None, cert_pem=None,
                        cert_sha256=None, error=initial.error,
                    )
                )
            else:
                enum_ports.append(port)

        def _enum_one_port(port: int) -> tuple[int, List["TlsProbeResult"]]:
            initial = initial_probes.get(port)
            log.info("Enumerating TLS ciphers on %s:%d …", host, port)
            enumerated = _enumerate_ciphers_for_port(
                host, port, config, initial,
            )
            if not enumerated and initial:
                enumerated = [initial]
            log.info(
                "  → %s:%d — %d cipher suite(s) across all versions",
                host, port, len(enumerated or []),
            )
            return port, enumerated or []

        # Run enumeration for multiple ports in parallel
        enum_results: dict[int, List["TlsProbeResult"]] = {}
        with ThreadPoolExecutor(
            max_workers=config.enum_max_workers,
            thread_name_prefix="tls-enum",
        ) as pool:
            enum_futures = {
                pool.submit(_enum_one_port, p): p for p in enum_ports
            }
            for future in as_completed(enum_futures):
                port, probes = future.result()
                enum_results[port] = probes
                if _progress:
                    _progress(f"port-enum-done {host}:{port} ciphers={len(probes)}")

        # Collect results in deterministic port order
        for port in enum_ports:
            for pr in enum_results.get(port, []):
                report.results.append(
                    TlsAnalysisResult(
                        target=target,
                        port=port,
                        success=pr.success,
                        tls_version=pr.tls_version,
                        cipher_name=pr.cipher_name,
                        cipher_bits=pr.cipher_bits,
                        alpn=pr.alpn,
                        cert_pem=pr.cert_pem,
                        cert_sha256=pr.cert_sha256,
                        error=pr.error,
                    )
                )
    else:
        # No enumeration — original behaviour (one result per port)
        for port in ports_list:
            result = initial_probes[port]
            report.results.append(
                TlsAnalysisResult(
                    target=target,
                    port=port,
                    success=result.success,
                    tls_version=result.tls_version,
                    cipher_name=result.cipher_name,
                    cipher_bits=result.cipher_bits,
                    alpn=result.alpn,
                    cert_pem=result.cert_pem,
                    cert_sha256=result.cert_sha256,
                    error=result.error,
                )
            )

    return report


def analyze_tls_from_tcp_scan(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    analysis_config: Optional[TlsAnalysisConfig] = None,
    connector: Optional[Callable[[str, int, float], bool]] = None,
    probe: Optional[TlsProbe] = None,
) -> tuple[TcpScanReport, TlsAnalysisReport]:
    tcp_config = tcp_config or TcpScanConfig()
    analysis_config = analysis_config or TlsAnalysisConfig()
    scan_report = scan_tcp_ports(target, config=tcp_config, connector=connector)
    analysis_report = analyze_tls_services(
        target,
        scan_report.open_ports,
        config=analysis_config,
        probe=probe,
    )
    if analysis_config.require_tls_handshake:
        analysis_report.results = [result for result in analysis_report.results if result.success]
    return scan_report, analysis_report
