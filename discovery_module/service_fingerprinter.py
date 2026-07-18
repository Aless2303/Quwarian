from __future__ import annotations

from dataclasses import dataclass, field
import base64
import json
import shlex
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional, Sequence

from .target_parser import Target


SshBannerReader = Callable[[str, int, float], bytes]
TlsHandshake = Callable[[str, int, float], str]


@dataclass
class FingerprinterConfig:
    timeout_seconds: float = 2.0
    max_workers: int = 100
    ssh_ports: Sequence[int] = (8022,)
    tls_ports: Sequence[int] = (31337,)


@dataclass(frozen=True)
class FingerprintResult:
    target: Target
    port: int
    protocol: str
    success: bool
    banner: Optional[str]
    error: Optional[str] = None


@dataclass
class FingerprintReport:
    target: Target
    results: List[FingerprintResult] = field(default_factory=list)


def _serialize_ports(ports: Iterable[int]) -> str:
    return ",".join(str(port) for port in ports)


def _remote_fingerprint_script() -> str:
    return """
import json
import os
import socket
import ssl

target = os.environ["FP_TARGET"]
ports = [int(p) for p in os.environ["FP_PORTS"].split(',') if p]
ssh_ports = {int(p) for p in os.environ["FP_SSH_PORTS"].split(',') if p}
tls_ports = {int(p) for p in os.environ["FP_TLS_PORTS"].split(',') if p}
timeout = float(os.environ["FP_TIMEOUT"])

def tcp_connect_check(host, port, timeout):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return None
    except Exception as exc:
        return str(exc)

def ssh_banner(host, port, timeout):
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        try:
            sock.sendall(b"SSH-2.0-Quwarian\\r\\n")
        except Exception:
            pass
        return sock.recv(1024)
    finally:
        sock.close()

def tls_handshake(host, port, timeout):
    context = ssl.create_default_context()
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert(binary_form=True)
            if cert:
                return ssl.DER_cert_to_PEM_cert(cert)
            return "tls:handshake"
    except Exception:
        sock.close()
        return tls_client_hello(host, port, timeout)
    finally:
        sock.close()

def tls_client_hello(host, port, timeout):
    client_hello = bytes.fromhex(
        "16 03 01 00 2f"
        "01 00 00 2b 03 03"
        "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        "00 00"
        "00 02 00 3c"
        "01 00"
    )
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(client_hello)
        data = sock.recv(2048)
        if data:
            return "tls:clienthello"
        raise RuntimeError("tls_clienthello_no_response")
    finally:
        sock.close()

results = []
for port in ports:
    if port in ssh_ports:
        try:
            connect_error = tcp_connect_check(target, port, timeout)
            if connect_error:
                results.append({"port": port, "protocol": "ssh", "success": False, "banner": None, "error": "tcp_connect_failed: " + connect_error})
                continue
            banner = ssh_banner(target, port, timeout)
            results.append({"port": port, "protocol": "ssh", "success": True, "banner": banner.decode('utf-8', 'replace').strip()})
        except Exception as exc:
            results.append({"port": port, "protocol": "ssh", "success": False, "banner": None, "error": str(exc)})
    if port in tls_ports:
        try:
            connect_error = tcp_connect_check(target, port, timeout)
            if connect_error:
                results.append({"port": port, "protocol": "tls", "success": False, "banner": None, "error": "tcp_connect_failed: " + connect_error})
                continue
            banner = tls_handshake(target, port, timeout)
            results.append({"port": port, "protocol": "tls", "success": True, "banner": banner})
        except Exception as exc:
            results.append({"port": port, "protocol": "tls", "success": False, "banner": None, "error": str(exc)})

print(json.dumps(results))
"""


def _default_ssh_banner_reader(host: str, port: int, timeout: float) -> bytes:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        try:
            sock.sendall(b"SSH-2.0-Quwarian\r\n")
        except Exception:
            pass
        return sock.recv(1024)
    finally:
        sock.close()


def _default_tls_handshake(host: str, port: int, timeout: float) -> str:
    context = ssl.create_default_context()
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert(binary_form=True)
            if cert:
                return ssl.DER_cert_to_PEM_cert(cert)
            return "tls:handshake"
    except Exception:
        sock.close()
        return _tls_client_hello_probe(host, port, timeout)
    finally:
        sock.close()


def _tls_client_hello_probe(host: str, port: int, timeout: float) -> str:
    client_hello = bytes.fromhex(
        "16 03 01 00 2f"
        "01 00 00 2b 03 03"
        "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        "00 00"
        "00 02 00 3c"
        "01 00"
    )
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(client_hello)
        data = sock.recv(2048)
        if data:
            return "tls:clienthello"
        raise RuntimeError("tls_clienthello_no_response")
    finally:
        sock.close()


def _tcp_connect_check(host: str, port: int, timeout: float) -> Optional[str]:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return None
    except Exception as exc:  # pragma: no cover - connectivity check
        return str(exc)


def _fingerprint_port(
    target: Target,
    port: int,
    *,
    config: FingerprinterConfig,
    ssh_reader: SshBannerReader,
    tls_handshake: TlsHandshake,
) -> Optional[FingerprintResult]:
    if port in config.ssh_ports:
        try:
            connect_error = _tcp_connect_check(str(target.value), port, config.timeout_seconds)
            if connect_error:
                return FingerprintResult(
                    target=target,
                    port=port,
                    protocol="ssh",
                    success=False,
                    banner=None,
                    error=f"tcp_connect_failed: {connect_error}",
                )
            banner = ssh_reader(str(target.value), port, config.timeout_seconds)
            decoded = banner.decode("utf-8", errors="replace").strip() if banner else ""
            return FingerprintResult(
                target=target,
                port=port,
                protocol="ssh",
                success=True,
                banner=decoded or None,
            )
        except Exception as exc:
            return FingerprintResult(
                target=target,
                port=port,
                protocol="ssh",
                success=False,
                banner=None,
                error=str(exc),
            )

    if port in config.tls_ports:
        try:
            connect_error = _tcp_connect_check(str(target.value), port, config.timeout_seconds)
            if connect_error:
                return FingerprintResult(
                    target=target,
                    port=port,
                    protocol="tls",
                    success=False,
                    banner=None,
                    error=f"tcp_connect_failed: {connect_error}",
                )
            banner = tls_handshake(str(target.value), port, config.timeout_seconds)
            return FingerprintResult(
                target=target,
                port=port,
                protocol="tls",
                success=True,
                banner=banner,
            )
        except Exception as exc:
            return FingerprintResult(
                target=target,
                port=port,
                protocol="tls",
                success=False,
                banner=None,
                error=str(exc),
            )

    return None


def aggressive_fingerprint(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[FingerprinterConfig] = None,
    ssh_reader: Optional[SshBannerReader] = None,
    tls_handshake: Optional[TlsHandshake] = None,
) -> FingerprintReport:
    config = config or FingerprinterConfig()
    ssh_reader = ssh_reader or _default_ssh_banner_reader
    tls_handshake = tls_handshake or _default_tls_handshake

    report = FingerprintReport(target=target)
    ports_list = list(ports)

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(
                _fingerprint_port,
                target,
                port,
                config=config,
                ssh_reader=ssh_reader,
                tls_handshake=tls_handshake,
            ): port
            for port in ports_list
        }
        for future in as_completed(future_map):
            result = future.result()
            if result:
                report.results.append(result)

    return report


def aggressive_fingerprint_via_ssh(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[FingerprinterConfig] = None,
    ssh_user: str,
    ssh_host: str,
    ssh_key_path: Optional[str] = None,
    ssh_port: int = 22,
    ssh_options: Optional[Sequence[str]] = None,
) -> FingerprintReport:
    config = config or FingerprinterConfig()
    ports_list = list(ports)

    script = _remote_fingerprint_script()
    command = [
        "ssh",
        "-p",
        str(ssh_port),
    ]
    for opt in ssh_options or []:
        command.extend(["-o", opt])
    if ssh_key_path:
        command.extend(["-i", ssh_key_path])
    command.append(f"{ssh_user}@{ssh_host}")
    script_b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    command_body = (
        "for _py in python3 python; do "
        "if command -v $_py >/dev/null 2>&1; then "
        "env FP_TARGET=\"{}\" FP_PORTS=\"{}\" FP_SSH_PORTS=\"{}\" FP_TLS_PORTS=\"{}\" FP_TIMEOUT=\"{}\" "
        "$_py -c \"import base64,sys; exec(base64.b64decode('{}'), {{}})\"; exit $?; "
        "fi; done; echo 'python not found on hop' >&2; exit 127".format(
            target.value,
            _serialize_ports(ports_list),
            _serialize_ports(config.ssh_ports),
            _serialize_ports(config.tls_ports),
            config.timeout_seconds,
            script_b64,
        )
    )
    remote_cmd = f"bash -lc {shlex.quote(command_body)}"
    command.append(remote_cmd)

    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "SSH hop failed")

    if not result.stdout.strip():
        raise RuntimeError(result.stderr.strip() or "SSH hop returned empty output")

    payload = json.loads(result.stdout)
    report = FingerprintReport(target=target)
    for item in payload:
        report.results.append(
            FingerprintResult(
                target=target,
                port=item["port"],
                protocol=item["protocol"],
                success=item["success"],
                banner=item.get("banner"),
                error=item.get("error"),
            )
        )
    return report
