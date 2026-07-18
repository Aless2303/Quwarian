from __future__ import annotations

from dataclasses import dataclass, field
import base64
import hashlib
import logging
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional, Sequence

from .target_parser import Target
from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports

try:
    import paramiko
except ImportError:  # pragma: no cover - handled at runtime
    paramiko = None  # type: ignore[assignment]


SocketFactory = Callable[[tuple[str, int], float], socket.socket]
TransportFactory = Callable[[socket.socket], "paramiko.Transport"]


@dataclass
class SshAnalysisConfig:
    timeout_seconds: float = 5.0
    max_workers: int = 50
    banner_timeout_seconds: Optional[float] = None
    allow_legacy_hostkeys: bool = True
    retries: int = 1
    keyscan_fallback: bool = True
    keyscan_key_types: Optional[Sequence[str]] = None
    require_ssh_banner: bool = True


@dataclass(frozen=True)
class SshAnalysisResult:
    target: Target
    port: int
    success: bool
    banner: Optional[str]
    host_key_type: Optional[str]
    host_key_fingerprint: Optional[str]
    kex_algorithms: List[str] = field(default_factory=list)
    host_key_algorithms: List[str] = field(default_factory=list)
    ciphers_c2s: List[str] = field(default_factory=list)
    ciphers_s2c: List[str] = field(default_factory=list)
    macs_c2s: List[str] = field(default_factory=list)
    macs_s2c: List[str] = field(default_factory=list)
    compression_c2s: List[str] = field(default_factory=list)
    compression_s2c: List[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class SshAnalysisReport:
    target: Target
    results: List[SshAnalysisResult] = field(default_factory=list)


def _format_fingerprint_sha256(key_bytes: bytes) -> str:
    digest = hashlib.sha256(key_bytes).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def _list_or_empty(value: Optional[Iterable[str]]) -> List[str]:
    return list(value) if value else []


def _read_banner_line(host: str, port: int, timeout: float) -> Optional[str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendall(b"SSH-2.0-Quwarian\r\n")
            except Exception:
                pass
            data = b""
            while b"\n" not in data and len(data) < 512:
                chunk = sock.recv(64)
                if not chunk:
                    break
                data += chunk
            line = data.split(b"\n", 1)[0].strip()
            return line.decode("utf-8", errors="replace") if line else None
    except Exception:
        return None


def _ssh_keyscan(
    host: str,
    port: int,
    timeout: float,
    key_types: Optional[Sequence[str]] = None,
) -> Optional[tuple[str, str]]:
    key_types = list(key_types) if key_types else [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ssh-rsa",
        "ssh-dss",
    ]
    # subprocess timeout = ssh-keyscan -T value + generous margin
    # ssh-keyscan's -T only covers the TCP connect phase; if the port
    # is open but not SSH, it hangs forever waiting for the banner.
    _proc_timeout = max(10, timeout * 3)

    def run_keyscan(args: list[str]) -> list[str]:
        try:
            result = subprocess.run(
                args, capture_output=True, text=True,
                check=False, timeout=_proc_timeout,
            )
        except subprocess.TimeoutExpired:
            return []
        except Exception:
            return []
        return result.stdout.splitlines()

    base_cmd = [
        "ssh-keyscan",
        "-T",
        str(int(max(1, round(timeout)))),
        "-p",
        str(port),
    ]

    lines = run_keyscan(base_cmd + ["-t", ",".join(key_types), host])
    if not lines:
        lines = run_keyscan(base_cmd + [host])

    for line in lines:
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        key_type = parts[1]
        try:
            key_bytes = base64.b64decode(parts[2].encode("ascii"))
        except Exception:
            continue
        return key_type, _format_fingerprint_sha256(key_bytes)
    return None


def _ssh_keyscan_all(
    host: str,
    port: int,
    timeout: float,
    key_types: Optional[Sequence[str]] = None,
) -> List[tuple[str, str]]:
    """Return *all* (key_type, fingerprint) pairs the server offers."""
    key_types = list(key_types) if key_types else [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ssh-rsa",
        "ssh-dss",
    ]

    # subprocess timeout = ssh-keyscan -T value + generous margin
    _proc_timeout = max(10, timeout * 3)

    def run_keyscan(args: list[str]) -> list[str]:
        try:
            result = subprocess.run(
                args, capture_output=True, text=True,
                check=False, timeout=_proc_timeout,
            )
        except subprocess.TimeoutExpired:
            return []
        except Exception:
            return []
        return result.stdout.splitlines()

    base_cmd = [
        "ssh-keyscan",
        "-T",
        str(int(max(1, round(timeout)))),
        "-p",
        str(port),
    ]

    lines = run_keyscan(base_cmd + ["-t", ",".join(key_types), host])
    if not lines:
        lines = run_keyscan(base_cmd + [host])

    found: List[tuple[str, str]] = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        key_type = parts[1]
        try:
            key_bytes = base64.b64decode(parts[2].encode("ascii"))
        except Exception:
            continue
        found.append((key_type, _format_fingerprint_sha256(key_bytes)))
    return found


def _extract_algorithm_lists(remote_kex_init, transport) -> dict:
    if remote_kex_init:
        return {
            "kex_algorithms": _list_or_empty(remote_kex_init.get("kex_algorithms")),
            "host_key_algorithms": _list_or_empty(remote_kex_init.get("server_host_key_algorithms")),
            "ciphers_c2s": _list_or_empty(remote_kex_init.get("encryption_algorithms_client_to_server")),
            "ciphers_s2c": _list_or_empty(remote_kex_init.get("encryption_algorithms_server_to_client")),
            "macs_c2s": _list_or_empty(remote_kex_init.get("mac_algorithms_client_to_server")),
            "macs_s2c": _list_or_empty(remote_kex_init.get("mac_algorithms_server_to_client")),
            "compression_c2s": _list_or_empty(remote_kex_init.get("compression_algorithms_client_to_server")),
            "compression_s2c": _list_or_empty(remote_kex_init.get("compression_algorithms_server_to_client")),
        }

    options = transport.get_security_options()
    return {
        "kex_algorithms": _list_or_empty(getattr(options, "kex", None)),
        "host_key_algorithms": _list_or_empty(getattr(options, "key_types", None)),
        "ciphers_c2s": _list_or_empty(getattr(options, "ciphers", None)),
        "ciphers_s2c": _list_or_empty(getattr(options, "ciphers", None)),
        "macs_c2s": _list_or_empty(getattr(options, "macs", None)),
        "macs_s2c": _list_or_empty(getattr(options, "macs", None)),
        "compression_c2s": _list_or_empty(getattr(options, "compression", None)),
        "compression_s2c": _list_or_empty(getattr(options, "compression", None)),
    }


def _default_transport_factory(sock: socket.socket):
    if paramiko is None:  # pragma: no cover - runtime guard
        raise RuntimeError("paramiko is required for SSH analysis")
    return paramiko.Transport(sock)


def _start_transport(transport, config: SshAnalysisConfig) -> None:
    transport.banner_timeout = config.banner_timeout_seconds or config.timeout_seconds
    transport.auth_timeout = config.timeout_seconds
    if config.allow_legacy_hostkeys:
        try:
            options = transport.get_security_options()
            key_types = list(getattr(options, "key_types", []) or [])
            if "ssh-dss" not in key_types:
                key_types.insert(0, "ssh-dss")
            options.key_types = key_types
        except Exception:
            pass
        try:
            disabled = getattr(transport, "disabled_algorithms", None)
            if isinstance(disabled, dict):
                pubkeys = list(disabled.get("pubkeys", []))
                disabled["pubkeys"] = [alg for alg in pubkeys if alg != "ssh-dss"]
                transport.disabled_algorithms = disabled
            else:
                transport.disabled_algorithms = {"pubkeys": []}
        except Exception:
            pass
    transport.start_client(timeout=config.timeout_seconds)


def _analyze_once(
    target: Target,
    port: int,
    *,
    config: SshAnalysisConfig,
    socket_factory: SocketFactory,
    transport_factory: TransportFactory,
) -> SshAnalysisResult:
    sock: Optional[socket.socket] = None
    transport = None
    try:
        sock = socket_factory((str(target.value), port), config.timeout_seconds)
        if config.banner_timeout_seconds:
            try:
                sock.settimeout(config.banner_timeout_seconds)
            except Exception:
                pass
        transport = transport_factory(sock)
        _start_transport(transport, config)

        banner = getattr(transport, "remote_version", None)
        host_key = transport.get_remote_server_key()
        host_key_type = host_key.get_name() if host_key else None
        host_key_fingerprint = _format_fingerprint_sha256(host_key.asbytes()) if host_key else None

        algorithm_lists = _extract_algorithm_lists(getattr(transport, "remote_kex_init", None), transport)

        return SshAnalysisResult(
            target=target,
            port=port,
            success=True,
            banner=banner,
            host_key_type=host_key_type,
            host_key_fingerprint=host_key_fingerprint,
            **algorithm_lists,
        )
    except Exception as exc:
        return SshAnalysisResult(
            target=target,
            port=port,
            success=False,
            banner=None,
            host_key_type=None,
            host_key_fingerprint=None,
            error=str(exc),
        )
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _analyze_ssh_port(
    target: Target,
    port: int,
    *,
    config: SshAnalysisConfig,
    socket_factory: SocketFactory,
    transport_factory: TransportFactory,
) -> SshAnalysisResult:
    attempts = max(1, config.retries + 1)
    last_result: Optional[SshAnalysisResult] = None
    for _ in range(attempts):
        last_result = _analyze_once(
            target,
            port,
            config=config,
            socket_factory=socket_factory,
            transport_factory=transport_factory,
        )
        if last_result.success:
            return last_result
        if not last_result.error:
            continue
        fallback_errors = (
            "Error reading SSH protocol banner",
            "No existing session",
            "Incompatible ssh peer",
        )
        if config.keyscan_fallback and any(token in last_result.error for token in fallback_errors):
            fallback_timeout = config.banner_timeout_seconds or config.timeout_seconds
            banner = _read_banner_line(str(target.value), port, fallback_timeout)
            all_keys = _ssh_keyscan_all(
                str(target.value),
                port,
                fallback_timeout,
                key_types=config.keyscan_key_types,
            )
            if all_keys:
                key_type, fingerprint = all_keys[0]
                return SshAnalysisResult(
                    target=target,
                    port=port,
                    success=True,
                    banner=banner,
                    host_key_type=key_type,
                    host_key_fingerprint=fingerprint,
                    host_key_algorithms=[kt for kt, _ in all_keys],
                )
            continue
        break
    return last_result or SshAnalysisResult(
        target=target,
        port=port,
        success=False,
        banner=None,
        host_key_type=None,
        host_key_fingerprint=None,
        error="unknown_error",
    )


def analyze_ssh_services(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[SshAnalysisConfig] = None,
    socket_factory: SocketFactory = socket.create_connection,
    transport_factory: Optional[TransportFactory] = None,
) -> SshAnalysisReport:
    if transport_factory is None:
        transport_factory = _default_transport_factory

    config = config or SshAnalysisConfig()
    report = SshAnalysisReport(target=target)
    ports_list = list(ports)

    if not ports_list:
        return report

    if paramiko is not None:
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)
        logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(
                _analyze_ssh_port,
                target,
                port,
                config=config,
                socket_factory=socket_factory,
                transport_factory=transport_factory,
            ): port
            for port in ports_list
        }
        for future in as_completed(future_map):
            report.results.append(future.result())

    return report


def filter_ssh_ports(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[SshAnalysisConfig] = None,
) -> List[int]:
    config = config or SshAnalysisConfig()
    ports_list = list(ports)
    if not ports_list or not config.require_ssh_banner:
        return ports_list

    filtered: List[int] = []
    banner_timeout = config.banner_timeout_seconds or config.timeout_seconds
    for port in ports_list:
        banner = _read_banner_line(str(target.value), port, banner_timeout)
        if banner and banner.startswith("SSH-"):
            filtered.append(port)
            continue
        if config.keyscan_fallback:
            if _ssh_keyscan(
                str(target.value),
                port,
                banner_timeout,
                key_types=config.keyscan_key_types,
            ):
                filtered.append(port)
    return filtered


def analyze_ssh_from_tcp_scan(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    analysis_config: Optional[SshAnalysisConfig] = None,
    connector: Optional[Callable[[str, int, float], bool]] = None,
    socket_factory: SocketFactory = socket.create_connection,
    transport_factory: Optional[TransportFactory] = None,
) -> tuple[TcpScanReport, SshAnalysisReport]:
    tcp_config = tcp_config or TcpScanConfig()
    analysis_config = analysis_config or SshAnalysisConfig()
    scan_report = scan_tcp_ports(target, config=tcp_config, connector=connector)
    candidate_ports = filter_ssh_ports(target, scan_report.open_ports, config=analysis_config)

    analysis_report = analyze_ssh_services(
        target,
        candidate_ports,
        config=analysis_config,
        socket_factory=socket_factory,
        transport_factory=transport_factory,
    )
    return scan_report, analysis_report
