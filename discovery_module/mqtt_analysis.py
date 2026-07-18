from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional

from .port_scanner import TcpScanConfig, TcpScanReport, scan_tcp_ports
from .target_parser import Target


MqttProbe = Callable[[str, int, "MqttAnalysisConfig", str], "MqttProbeResult"]


@dataclass
class MqttAnalysisConfig:
    timeout_seconds: float = 5.0
    max_workers: int = 20
    verify_cert: bool = False
    allow_legacy_tls: bool = True
    mqtt_ports: tuple[int, ...] = (1883,)
    mqtts_ports: tuple[int, ...] = (8883,)

    def service_map(self) -> dict[int, str]:
        return {**{port: "mqtt" for port in self.mqtt_ports}, **{port: "mqtts" for port in self.mqtts_ports}}


@dataclass(frozen=True)
class MqttProbeResult:
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    connack_code: Optional[int]
    response_hex: Optional[str]
    error: Optional[str]


@dataclass(frozen=True)
class MqttAnalysisResult:
    target: Target
    port: int
    service: str
    success: bool
    tls_version: Optional[str]
    cipher_name: Optional[str]
    cipher_bits: Optional[int]
    cert_pem: Optional[str]
    cert_sha256: Optional[str]
    connack_code: Optional[int]
    response_hex: Optional[str]
    error: Optional[str]


@dataclass
class MqttAnalysisReport:
    target: Target
    results: List[MqttAnalysisResult] = field(default_factory=list)


def _build_mqtt_connect(client_id: str) -> bytes:
    client_id_bytes = client_id.encode("utf-8")
    variable_header = b"\x00\x04MQTT\x04\x02\x00\x3c"
    payload = len(client_id_bytes).to_bytes(2, "big") + client_id_bytes
    remaining_length = len(variable_header) + len(payload)
    fixed_header = bytes([0x10, remaining_length])
    return fixed_header + variable_header + payload


def _recv_some(sock: socket.socket, timeout: float, max_bytes: int = 4096) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(max_bytes)
    except socket.timeout:
        return b""


def _mqtt_plaintext_probe(host: str, port: int, config: MqttAnalysisConfig) -> MqttProbeResult:
    try:
        sock = socket.create_connection((host, port), timeout=config.timeout_seconds)
    except OSError as exc:
        return MqttProbeResult(False, None, None, None, None, None, None, None, str(exc))
    sock.settimeout(config.timeout_seconds)
    try:
        sock.sendall(_build_mqtt_connect("quwarian"))
        data = _recv_some(sock, config.timeout_seconds)
    finally:
        sock.close()

    if not data:
        return MqttProbeResult(False, None, None, None, None, None, None, None, "no_response")
    response_hex = data.hex()
    connack_code = None
    if len(data) >= 4 and data[0] == 0x20:
        # Parse MQTT variable-length remaining length field (supports v3.1.1 and v5)
        remaining_len = 0
        multiplier = 1
        idx = 1
        while idx < len(data) and idx < 5:
            byte = data[idx]
            remaining_len += (byte & 0x7F) * multiplier
            multiplier *= 128
            idx += 1
            if not (byte & 0x80):
                break
        # Return code / reason code is 2 bytes into the variable header
        if len(data) >= idx + 2:
            connack_code = data[idx + 1]
    return MqttProbeResult(
        success=connack_code == 0,
        tls_version=None,
        cipher_name=None,
        cipher_bits=None,
        cert_pem=None,
        cert_sha256=None,
        connack_code=connack_code,
        response_hex=response_hex,
        error=None if connack_code is not None else "invalid_connack",
    )


def _mqtt_tls_probe(host: str, port: int, config: MqttAnalysisConfig) -> MqttProbeResult:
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
        return MqttProbeResult(False, None, None, None, None, None, None, None, str(exc))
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
            return MqttProbeResult(
                success=True,
                tls_version=tls_version,
                cipher_name=cipher[0],
                cipher_bits=cipher[2],
                cert_pem=cert_pem,
                cert_sha256=cert_sha256,
                connack_code=None,
                response_hex=None,
                error=None,
            )
    except Exception as exc:
        return MqttProbeResult(False, None, None, None, None, None, None, None, str(exc))
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _default_mqtt_probe(host: str, port: int, config: MqttAnalysisConfig, service: str) -> MqttProbeResult:
    if service == "mqtt":
        return _mqtt_plaintext_probe(host, port, config)
    return _mqtt_tls_probe(host, port, config)


def analyze_mqtt_services(
    target: Target,
    ports: Iterable[int],
    *,
    config: Optional[MqttAnalysisConfig] = None,
    probe: Optional[MqttProbe] = None,
) -> MqttAnalysisReport:
    config = config or MqttAnalysisConfig()
    probe = probe or _default_mqtt_probe

    ports_list = list(ports)
    report = MqttAnalysisReport(target=target)
    if not ports_list:
        return report

    service_map = config.service_map()

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(probe, str(target.value), port, config, service_map.get(port, "mqtt")): port
            for port in ports_list if port in service_map
        }
        for future in as_completed(future_map):
            port = future_map[future]
            service = service_map.get(port, "mqtt")
            try:
                result = future.result()
            except Exception as exc:
                result = MqttProbeResult(False, None, None, None, None, None, None, None, str(exc))
            report.results.append(
                MqttAnalysisResult(
                    target=target,
                    port=port,
                    service=service,
                    success=result.success,
                    tls_version=result.tls_version,
                    cipher_name=result.cipher_name,
                    cipher_bits=result.cipher_bits,
                    cert_pem=result.cert_pem,
                    cert_sha256=result.cert_sha256,
                    connack_code=result.connack_code,
                    response_hex=result.response_hex,
                    error=result.error,
                )
            )
    return report


def analyze_mqtt_from_tcp_scan(
    target: Target,
    *,
    tcp_config: Optional[TcpScanConfig] = None,
    analysis_config: Optional[MqttAnalysisConfig] = None,
    probe: Optional[MqttProbe] = None,
) -> tuple[TcpScanReport, MqttAnalysisReport]:
    tcp_config = tcp_config or TcpScanConfig()
    analysis_config = analysis_config or MqttAnalysisConfig()
    ports_to_scan = sorted(analysis_config.service_map().keys())
    scan_report = scan_tcp_ports(target, ports=ports_to_scan, config=tcp_config)
    report = analyze_mqtt_services(target, scan_report.open_ports, config=analysis_config, probe=probe)
    return scan_report, report
