#!/usr/bin/env python3
"""Unified discovery scan script.

Performs the full scan pipeline **in-process** so the TCP port scan runs
only ONCE per target and its results are shared by every analysis module.

Flow per IP:
  1. TCP scan (all 65535 ports)  →  open_ports
  2. UDP probes  →  udp_results
  3. SSH analysis   (uses open_ports)
  4. TLS analysis   (uses open_ports)
  5. STARTTLS analysis (uses open_ports)
  6. DB crypto analysis (uses open_ports)
  7. MQTT analysis  (uses open_ports)
  8. Other services (uses open_ports + fixed UDP ports)
  9. VPN analysis   (uses open_ports + UDP ports)
 10. QUIC analysis  (UDP only, independent)
 11. Certificate analysis (uses results from 4-8)
 12. Topology mapping (global, runs once at the end)
 13. Crypto analysis (reads all scan data from DB, normalizes, KB lookup, persists findings)

Usage examples
--------------
  python3 scripts/run_full_scan.py 10.0.10.252
  python3 scripts/run_full_scan.py 10.0.10.0/24 --modules tcp ssh tls
  python3 scripts/run_full_scan.py 10.0.10.1-10.0.10.5 --modules tcp udp vpn
  python3 scripts/run_full_scan.py 10.0.10.252 10.1.30.189 \\
      --modules all --db-dsn "postgresql://disco:disco@localhost/discovery"
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import threading
import time
import concurrent.futures
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from discovery_module import (
    DatabaseCryptoAnalysisConfig,
    DEFAULT_DB_CRYPTO_PORTS,
    MqttAnalysisConfig,
    OtherServiceResult,
    OtherServicesConfig,
    OtherServicesReport,
    QuicAnalysisConfig,
    SshAnalysisConfig,
    StarttlsAnalysisConfig,
    TcpScanConfig,
    TcpScanReport,
    TlsAnalysisConfig,
    UdpScanConfig,
    VpnAnalysisConfig,
    VpnAnalysisReport,
    VpnAnalysisResult,
    analyze_db_crypto_services,
    analyze_mqtt_services,
    analyze_other_services,
    analyze_quic_services,
    analyze_ssh_services,
    analyze_starttls_services,
    analyze_tls_services,
    analyze_vpn_services,
    default_udp_probes,
    DEFAULT_VPN_PORTS,
    filter_ssh_ports,
    scan_tcp_ports,
    scan_udp_probes,
)
from discovery_module.port_scanner import (
    UdpDiscoveryConfig,
    UdpDiscoveryReport,
    scan_udp_ports,
    TOP_1000_UDP_PORTS,
)
from discovery_module.udp_service_classifier import (
    UdpClassificationConfig,
    UdpClassificationReport,
    classify_udp_services,
)
from discovery_module.certificate_analysis import (
    analyze_certificates,
    collect_certificate_sources,
)
from discovery_module.smb_analysis import SmbAnalysisReport, analyze_smb
from discovery_module.db import database_from_env_configured
from discovery_module.target_parser import Target
from discovery_module.nmap_scanner import NmapScanConfig, NmapScanReport, nmap_scan, nmap_is_available
from discovery_module.scan_comparison import (
    ScanComparisonReport,
    compare_scans,
    format_comparison_text,
)
from discovery_module.topology_mapping import (
    TopologyHost,
    TopologyMappingConfig,
    TopologyPort,
    TopologyVpnResult,
    build_topology,
)
from crypto_analysis.analyzer import CryptoAnalyzer

# ---------------------------------------------------------------------------
# All known module names (order = execution order)
# ---------------------------------------------------------------------------
ALL_MODULES = [
    "tcp",
    "udp",
    "ssh",
    "tls",
    "starttls",
    "db_crypto",
    "mqtt",
    "dns",
    "snmp",
    "rdp",
    "vpn",
    "quic",
    "smb",
    "certificate",
    "topology",
    "crypto_analysis",
]

# ---------------------------------------------------------------------------
# Target expansion helpers
# ---------------------------------------------------------------------------

def _expand_single(token: str) -> List[str]:
    """Expand a single target token into a list of IPv4 address strings."""
    token = token.strip()
    if not token:
        return []

    # CIDR
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
            return [str(h) for h in net.hosts()] or [str(net.network_address)]
        except ValueError:
            print(f"[WARN] Invalid CIDR: {token}", file=sys.stderr)
            return []

    # Range (start-end)
    if "-" in token:
        parts = token.split("-", 1)
        try:
            start = ipaddress.IPv4Address(parts[0].strip())
            end = ipaddress.IPv4Address(parts[1].strip())
            if int(end) < int(start):
                start, end = end, start
            return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
        except ValueError:
            print(f"[WARN] Invalid range: {token}", file=sys.stderr)
            return []

    # Single IP
    try:
        ipaddress.IPv4Address(token)
        return [token]
    except ValueError:
        print(f"[WARN] Invalid IP: {token}", file=sys.stderr)
        return []


def expand_targets(raw_targets: List[str]) -> List[str]:
    """Expand a list of raw target tokens, deduplicate, preserve order."""
    seen: set[str] = set()
    result: List[str] = []
    for tok in raw_targets:
        for ip in _expand_single(tok):
            if ip not in seen:
                seen.add(ip)
                result.append(ip)
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Unified discovery scan — runs selected modules for each target IP.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python3 scripts/run_full_scan.py 10.0.10.252
  python3 scripts/run_full_scan.py 10.0.10.0/24 --modules tcp ssh tls
  python3 scripts/run_full_scan.py 10.0.10.1-10.0.10.5 --modules tcp udp vpn
  python3 scripts/run_full_scan.py 10.0.10.252 10.1.30.189 --modules all
""",
    )

    # --- Targets ---
    parser.add_argument(
        "targets",
        nargs="+",
        help="One or more targets: single IP, CIDR (10.0.10.0/24), or range (10.0.10.1-10.0.10.5)",
    )

    # --- Module selection ---
    parser.add_argument(
        "--modules",
        nargs="+",
        default=["all"],
        choices=ALL_MODULES + ["all"],
        help="Modules to run (default: all). Use 'all' or list specific ones.",
    )

    # --- Timeout / tuning knobs ---
    parser.add_argument("--tcp-timeout", type=float, default=3.0, help="TCP scan timeout (s)")
    parser.add_argument("--tcp-workers", type=int, default=200, help="TCP scan max workers")
    parser.add_argument("--no-phantom", action="store_true", help="Disable phantom detection")
    parser.add_argument("--udp-timeout", type=float, default=2.0, help="UDP probe timeout (s)")
    parser.add_argument("--udp-retries", type=int, default=2, help="UDP probe retries")

    # --- UDP discovery (Phase 1: port scanning) ---
    parser.add_argument(
        "--udp-scan-mode", default="all",
        choices=["all", "top1000", "custom", "skip"],
        help="UDP port-discovery mode (default: all = all 65535 ports). "
             "'top1000' scans the most common UDP ports. "
             "'custom' requires --udp-scan-ports. "
             "'skip' disables UDP discovery entirely.",
    )
    parser.add_argument(
        "--udp-scan-ports", default="",
        help="Comma-separated UDP ports for --udp-scan-mode=custom (e.g. 53,161,500,1194)",
    )
    parser.add_argument(
        "--udp-scan-timeout", type=float, default=2.0,
        help="Timeout per UDP discovery probe (s) (default: 2.0)",
    )
    parser.add_argument(
        "--udp-scan-workers", type=int, default=300,
        help="Max parallel workers for UDP port discovery (default: 300)",
    )
    parser.add_argument(
        "--udp-scan-retries", type=int, default=2,
        help="Retries per port during UDP discovery (default: 2)",
    )
    parser.add_argument(
        "--udp-scan-max-open-filtered", type=int, default=500,
        help="Cap on open|filtered ports forwarded to classification (default: 500). "
             "When a host drops all ICMP, every port looks open|filtered; classifying "
             "60k+ ports is pointless. The cap prioritises well-known ports.",
    )

    parser.add_argument("--ssh-timeout", type=float, default=6.0, help="SSH analysis timeout (s)")
    parser.add_argument("--tls-timeout", type=float, default=15.0, help="TLS handshake timeout (s)")
    parser.add_argument("--no-tls-enum", action="store_true", help="Disable TLS cipher enumeration (single probe per port)")
    parser.add_argument("--tls-max-ciphers", type=int, default=50, help="Max ciphers per TLS version during enumeration")
    parser.add_argument("--tls-enum-timeout", type=float, default=10.0, help="Timeout per openssl probe during TLS enumeration (s)")
    parser.add_argument("--tls-enum-workers", type=int, default=4, help="Parallel ports during TLS cipher enumeration")
    parser.add_argument("--starttls-timeout", type=float, default=15.0, help="STARTTLS timeout (s)")
    parser.add_argument("--xmpp-domain", default=None, help="Domain for XMPP STARTTLS stream header (e.g. example.com)")
    parser.add_argument("--db-crypto-timeout", type=float, default=8.0, help="DB crypto timeout (s)")
    parser.add_argument(
        "--extra-db-ports", default="",
        help="Extra DB ports as port:service pairs (e.g. 15432:postgresql,33060:mysql)",
    )
    parser.add_argument("--mqtt-timeout", type=float, default=6.0, help="MQTT timeout (s)")
    parser.add_argument("--mqtts-ports", default="8883", help="MQTTS ports (comma-separated)")
    parser.add_argument(
        "--extra-mqtt-ports", default="",
        help="Extra MQTT ports as port:service pairs (e.g. 18883:mqtts,11883:mqtt)",
    )
    parser.add_argument("--other-timeout", type=float, default=6.0, help="Other services timeout (s)")
    parser.add_argument("--other-retries", type=int, default=3, help="Other services retries")
    parser.add_argument("--snmp-community", default="public", help="SNMP community string (default: public)")
    parser.add_argument("--vpn-udp-ports", default="500,4500,1194,51820", help="VPN UDP ports")
    parser.add_argument("--vpn-timeout", type=float, default=8.0, help="VPN probe timeout (s)")
    parser.add_argument("--vpn-udp-retries", type=int, default=5, help="VPN UDP retries")
    parser.add_argument("--no-vpn-enum", action="store_true", help="Disable VPN IKE cipher suite enumeration")
    parser.add_argument("--quic-udp-ports", default="443,8080,9443", help="QUIC UDP ports")
    parser.add_argument("--quic-timeout", type=float, default=6.0, help="QUIC timeout (s)")
    parser.add_argument("--quic-retries", type=int, default=5, help="QUIC retries")
    parser.add_argument("--quic-min-size", type=int, default=1200, help="QUIC min packet size")

    # --- Crypto analysis ---
    parser.add_argument(
        "--no-crypto-analysis", action="store_true",
        help="Skip the crypto-analysis step even if the module is selected",
    )
    parser.add_argument(
        "--crypto-kb-path", default=None,
        help="Path to knowledge-base JSON (default: knowledge_base_0.json in project root)",
    )

    # --- DB ---
    parser.add_argument("--db-dsn", default=None, help="PostgreSQL DSN for persistence")
    parser.add_argument("--no-db-auto-setup", action="store_true", help="Disable DB auto-setup")
    parser.add_argument("--scope-note", default=None, help="Scan name / note stored in DB")
    # Optional upfront credentialed inspection (Flow 2): after the scan completes,
    # log into this host over SSH and enrich its findings with detected runtime +
    # validated remediation. The key path is on the machine running this script.
    parser.add_argument("--inspect-ip", default=None, help="Host IP(s) to inspect with shared SSH credentials after the scan (space/comma-separated)")
    parser.add_argument("--inspect-username", default="root", help="SSH username for the shared --inspect-ip credentials")
    parser.add_argument("--inspect-port", type=int, default=22, help="SSH port for the shared --inspect-ip credentials")
    parser.add_argument("--inspect-key-path", default=None, help="SSH private key path for the shared --inspect-ip credentials")
    parser.add_argument("--inspect-password", default=None, help="SSH password for the shared --inspect-ip credentials")
    parser.add_argument("--inspect-targets-json", default=None, help="JSON list of per-host inspection targets, each with its own credentials: [{\"ip\",\"username\",\"port\",\"key_path\",\"password\"}, ...]")

    # --- Parallelism ---
    parser.add_argument(
        "--workers-ip",
        type=int,
        default=4,
        help="Max IPs to scan concurrently (default: 4). Set to 1 for sequential.",
    )

    # --- Nmap integration ---
    parser.add_argument(
        "--no-nmap", action="store_true",
        help="Disable the parallel nmap scan engine (connect-only mode)",
    )
    parser.add_argument(
        "--nmap-timing", type=int, default=4, choices=range(0, 6),
        help="Nmap timing template -T<n> (0=paranoid, 5=insane, default=4)",
    )
    parser.add_argument(
        "--nmap-timeout", type=float, default=600.0,
        help="Max wall-clock seconds for the nmap process per IP (default: 600)",
    )
    parser.add_argument(
        "--nmap-no-sV", action="store_true",
        help="Disable nmap service version detection (-sV)",
    )
    parser.add_argument(
        "--nmap-no-os", action="store_true",
        help="Disable nmap OS detection (-O)",
    )
    parser.add_argument(
        "--nmap-no-udp", action="store_true",
        help="Disable nmap UDP scan (-sU)",
    )
    parser.add_argument(
        "--nmap-udp-ports", default="53,67,68,69,123,161,162,443,500,514,1194,1701,4500,5353,51820",
        help="UDP ports for nmap scan (comma-separated)",
    )
    parser.add_argument(
        "--ip-timeout", type=float, default=3600.0,
        help="Max wall-clock seconds for the ENTIRE pipeline per IP (default: 3600 = 1h). "
             "Prevents a single unresponsive host from blocking the scan.",
    )
    parser.add_argument(
        "--no-host-discovery", action="store_true",
        help="Skip host-discovery (ping / quick TCP check) and scan every IP. "
             "By default, unreachable hosts are skipped early.",
    )
    parser.add_argument(
        "--discovery-timeout", type=float, default=2.0,
        help="Timeout in seconds for the host-discovery probe (default: 2).",
    )

    # --- Celery distributed mode ---
    parser.add_argument(
        "--use-celery", action="store_true",
        help="Distribute IP scans via Celery workers instead of local threads. "
             "Requires RabbitMQ broker and Redis result backend to be running. "
             "When not set, runs in-process with ThreadPoolExecutor (default).",
    )
    parser.add_argument(
        "--celery-timeout", type=float, default=7200.0,
        help="Max seconds to wait for ALL Celery tasks to finish (default: 7200 = 2h). "
             "Individual per-IP timeouts are controlled by CELERY_TASK_TIME_LIMIT env var.",
    )

    return parser.parse_args(argv)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_ports(value: str) -> list[int]:
    ports: list[int] = []
    for token in value.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            port = int(token)
        except ValueError:
            raise ValueError(
                f"Invalid port '{token}': must be an integer in 1-65535"
            )
        if not (1 <= port <= 65535):
            raise ValueError(f"Port {port} out of range: must be in 1-65535")
        ports.append(port)
    return ports


def _parse_extra_service_ports(value: str) -> dict[int, str]:
    """Parse ``port:service`` pairs, e.g. ``15432:postgresql,33060:mysql``."""
    result: dict[int, str] = {}
    for token in value.split(","):
        token = token.strip()
        if not token:
            continue
        if ":" not in token:
            raise ValueError(f"Invalid extra port spec (expected port:service): {token!r}")
        port_s, service = token.split(":", 1)
        port_s = port_s.strip()
        try:
            port = int(port_s)
        except ValueError:
            raise ValueError(
                f"Invalid port '{port_s}' in {token!r}: must be an integer in 1-65535"
            )
        if not (1 <= port <= 65535):
            raise ValueError(f"Port {port} out of range in {token!r}: must be in 1-65535")
        result[port] = service.strip().lower()
    return result


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Host discovery — fast alive check before full scan
# ---------------------------------------------------------------------------
# Common well-known TCP ports used for a quick connect check.
_DISCOVERY_TCP_PORTS = (22, 80, 443, 3306, 8080, 8443)


def _is_host_alive(ip: str, timeout: float = 2.0) -> bool:
    """Return True if *ip* responds to ICMP echo or accepts TCP on a common port.

    Used as a FALLBACK when batch discovery is unavailable.
    """
    import subprocess as _sp

    # Loopback is always up — and is frequently unpingable in restricted or
    # sandboxed environments — so treat it as alive without probing.
    try:
        if ipaddress.ip_address(ip).is_loopback:
            return True
    except ValueError:
        pass

    try:
        result = _sp.run(
            ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip],
            stdout=_sp.DEVNULL,
            stderr=_sp.DEVNULL,
            timeout=timeout + 1,
        )
        if result.returncode == 0:
            return True
    except Exception:
        pass

    import socket as _sock
    for port in _DISCOVERY_TCP_PORTS:
        try:
            s = _sock.create_connection((ip, port), timeout=timeout)
            s.close()
            return True
        except OSError:
            continue

    return False


def discover_alive_hosts(ips: List[str], timeout: float = 2.0) -> set[str]:
    """Batch host discovery — return the set of IPs that are alive.

    Strategy (fastest first):
      1. ``nmap -sn`` (ping scan) — scans entire list in one shot (~2-5s
         per /24).  Works without root via TCP connect to 80/443 + ICMP.
      2. Parallel ``ping`` fallback — if nmap is unavailable, runs
         concurrent pings with a thread pool.

    Returns only the IPs from *ips* that responded.
    """
    import subprocess as _sp

    alive: set[str] = set()

    # ── Strategy 1: nmap -sn (batch, very fast) ─────────────────────
    nmap_bin = None
    for candidate in ("nmap", "/usr/bin/nmap", "/usr/local/bin/nmap"):
        try:
            r = _sp.run([candidate, "--version"], capture_output=True, timeout=5)
            if r.returncode == 0:
                nmap_bin = candidate
                break
        except Exception:
            continue

    if nmap_bin:
        try:
            # Feed all IPs via -iL stdin
            # Use extra TCP probe ports to catch routers/switches that
            # don't respond on the default 80/443 probes.
            # -PS: TCP SYN/connect probes (works without root)
            # Ports: 22 SSH, 80 HTTP, 443 HTTPS, 161 SNMP(TCP),
            #        179 BGP, 8443 alt-HTTPS — common on network devices.
            ip_list = "\n".join(ips)
            result = _sp.run(
                [nmap_bin, "-sn", "-T4", "--max-retries", "1",
                 "-PS22,80,443,161,179,8443",
                 "--host-timeout", f"{int(timeout)}s", "-iL", "-"],
                input=ip_list, capture_output=True, text=True,
                timeout=max(30, len(ips) * 0.1),  # generous overall timeout
            )
            # Parse: "Nmap scan report for 10.0.10.19" lines (only up hosts)
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith("Nmap scan report for "):
                    # Skip lines with "[host down]"
                    if "[host down]" in line:
                        continue
                    # Extract IP — it's the last word, possibly in parens
                    parts = line.split()
                    candidate_ip = parts[-1].strip("()")
                    try:
                        ipaddress.IPv4Address(candidate_ip)
                        alive.add(candidate_ip)
                    except ValueError:
                        pass
            # Only trust nmap when it actually found hosts. An empty result
            # (e.g. all probes filtered, or nmap quirks on loopback) must NOT
            # be taken as "everything is down" — fall through to the robust
            # per-host check so we don't silently skip real hosts.
            if alive:
                return alive
        except Exception:
            pass  # fall through to parallel per-host check

    # ── Strategy 2: parallel per-host fallback (ICMP ping + TCP connect) ──
    # Reached when nmap is unavailable OR nmap ran but found nothing. Uses
    # _is_host_alive (ping AND a TCP connect on common ports, plus the
    # loopback shortcut) so a host that filters ICMP but accepts TCP — or the
    # loopback interface — is still detected.
    def _check_one(ip: str) -> Optional[str]:
        return ip if _is_host_alive(ip, timeout=timeout) else None

    with ThreadPoolExecutor(max_workers=64, thread_name_prefix="alive") as pool:
        for result_ip in pool.map(_check_one, ips):
            if result_ip:
                alive.add(result_ip)

    return alive


# ---------------------------------------------------------------------------
# Nmap-based service routing
# ---------------------------------------------------------------------------
# After nmap -sV identifies what service runs on each port, we use that
# information to route non-standard ports to the correct analysis module.
# This eliminates the dependency on hardcoded port→service maps for modules
# like db_crypto, starttls, mqtt, and other_services.

# nmap service_name → our internal db_crypto service type
_NMAP_TO_DB_CRYPTO: Dict[str, str] = {
    "postgresql": "postgresql",
    "mysql": "mysql",
    "ms-sql-s": "mssql",
    "ms-sql-m": "mssql",
    "mongodb": "mongodb",
    "mongod": "mongodb",
    "redis": "redis",
    "mariadb": "mysql",
    "cockroachdb": "postgresql",  # CockroachDB speaks PostgreSQL wire protocol
}

# nmap service_name → our internal starttls service type
_NMAP_TO_STARTTLS: Dict[str, str] = {
    "ftp": "ftp",
    "smtp": "smtp",
    "submission": "smtp",
    "pop3": "pop3",
    "imap": "imap",
    "ldap": "ldap",
    "xmpp-client": "xmpp-c2s",
    "xmpp-server": "xmpp-s2s",
    "jabber": "xmpp-c2s",
    "sieve": "sieve",
}

# nmap service_name → our internal mqtt type
_NMAP_TO_MQTT: Dict[str, str] = {
    "mqtt": "mqtt",
}

# nmap service_name → our internal other_services type
_NMAP_TO_OTHER: Dict[str, str] = {
    "domain": "dns",
    "snmp": "snmp",
    "snmptrap": "snmp",
    "ms-wbt-server": "rdp",      # nmap name for RDP
    "domain-s": "dot",           # DNS over TLS
}

# nmap service_name values that indicate plaintext HTTP
_NMAP_HTTP_SERVICES: frozenset = frozenset({
    "http", "http-alt", "http-proxy",
})

# nmap service_name → canonical KB name for plaintext TCP services.
# These are services that nmap identifies as running without TLS and that
# are NOT already handled by STARTTLS analysis (where we try to upgrade).
# Keys: nmap service_name (lowercase). Values: canonical name from KB.
_NMAP_PLAINTEXT_TCP_SERVICES: Dict[str, str] = {
    "telnet":       "Telnet",
    "rtelnet":      "Telnet",
    "vnc":          "VNC-plaintext",
    "rfb":          "VNC-plaintext",         # nmap sometimes reports VNC as rfb
    "rsync":        "RSYNC-plaintext",
    "syslog":       "Syslog-plaintext",
    "amqp":         "AMQP-plaintext",
    "nfs":          "NFS-plaintext",
    "grpc":         "gRPC-plaintext",
    "sip":          "SIP-plaintext",
    "iscsi":        "iSCSI-plaintext",
    "modbus":       "Modbus-plaintext",
}


def _build_service_ports_from_nmap(
    nmap_report: Optional["NmapScanReport"],
    open_ports: List[int],
) -> Dict[str, Dict[int, str]]:
    """Build dynamic service_ports dicts from nmap service fingerprinting.

    Returns a dict with keys ``"db_crypto"``, ``"starttls"``, ``"mqtt"``,
    ``"other_tcp"``, ``"plaintext_http"``, ``"vpn_udp"``.
    Each maps ``port → service_type``.

    TCP: Only ports in *open_ports* are considered.
    UDP: VPN-related services (openvpn, wireguard) are collected from
    nmap UDP scan results regardless of *open_ports* (UDP has its own
    port list).

    Ports that nmap identified with ``tunnel="ssl"`` are skipped for
    STARTTLS (they're already TLS, not STARTTLS).
    """
    result: Dict[str, Dict[int, str]] = {
        "db_crypto": {},
        "starttls": {},
        "mqtt": {},
        "other_tcp": {},
        "plaintext_http": {},
        "plaintext_tcp": {},
        "vpn_udp": {},
    }

    if nmap_report is None or not nmap_report.nmap_available:
        return result

    open_set = set(open_ports)

    # Map nmap service names to VPN internal types (for UDP detection)
    _NMAP_TO_VPN: Dict[str, str] = {
        "openvpn": "openvpn",
        "isakmp": "ike",
        "ike": "ike",
    }

    for (proto, port), svc_info in nmap_report.service_map.items():
        svc_name = (svc_info.get("service_name") or "").lower()
        tunnel = (svc_info.get("tunnel") or "").lower()

        if not svc_name:
            continue

        # ── UDP services: VPN detection ───────────────────────────────────
        if proto == "udp":
            vpn_svc = _NMAP_TO_VPN.get(svc_name)
            if vpn_svc:
                result["vpn_udp"][port] = vpn_svc
            # WireGuard: nmap may not identify it by name, but if we see
            # port 51820 open on UDP, assume WireGuard (IANA-assigned).
            # Also check for explicit nmap detection.
            if svc_name == "wireguard":
                result["vpn_udp"][port] = "wireguard"
            continue  # skip TCP routing for UDP ports

        # ── TCP services ──────────────────────────────────────────────────
        if proto != "tcp" or port not in open_set:
            continue

        # DB crypto routing
        db_svc = _NMAP_TO_DB_CRYPTO.get(svc_name)
        if db_svc:
            result["db_crypto"][port] = db_svc
            continue

        # STARTTLS routing (skip if already SSL-wrapped)
        starttls_svc = _NMAP_TO_STARTTLS.get(svc_name)
        if starttls_svc and tunnel != "ssl":
            result["starttls"][port] = starttls_svc
            continue

        # MQTT routing
        mqtt_svc = _NMAP_TO_MQTT.get(svc_name)
        if mqtt_svc:
            result["mqtt"][port] = mqtt_svc
            continue

        # Other services (TCP)
        other_svc = _NMAP_TO_OTHER.get(svc_name)
        if other_svc:
            result["other_tcp"][port] = other_svc
            continue

        # Plaintext HTTP detection
        if svc_name in _NMAP_HTTP_SERVICES and tunnel != "ssl":
            result["plaintext_http"][port] = "http"
            continue

        # Plaintext TCP services (Telnet, VNC, RSYNC, etc.)
        # Only flag if nmap did not detect TLS wrapping on the port.
        plaintext_svc = _NMAP_PLAINTEXT_TCP_SERVICES.get(svc_name)
        if plaintext_svc and tunnel != "ssl":
            result["plaintext_tcp"][port] = plaintext_svc

        # STARTTLS services (ftp, smtp, imap, pop3, ldap, xmpp) that nmap
        # detected WITHOUT tunnel="ssl" may also operate in plaintext if
        # STARTTLS negotiation fails or is disabled.  We record them here as
        # a secondary finding — the STARTTLS module will have already tried
        # to upgrade and its result (success/fail) determines the real finding.
        # We do NOT add them to plaintext_tcp here to avoid double-reporting;
        # the STARTTLS analyzer's detect_plaintext_service() handles this.

    return result


def _needs_tcp(modules: list[str]) -> bool:
    """Return True if any selected module requires TCP scan data."""
    # smb needs TCP 139/445 to be discovered first — without it a smb-only
    # scan would find no ports and silently do nothing.
    tcp_dependent = {"ssh", "tls", "starttls", "db_crypto", "mqtt", "rdp", "vpn", "certificate", "smb"}
    return bool(tcp_dependent & set(modules))


# ---------------------------------------------------------------------------
# Core scan pipeline for a single IP  (parallelised)
# ---------------------------------------------------------------------------

# Thread-safe print buffer: each IP collects output, flushes at the end.
_print_lock = threading.Lock()



def _run_ssh(target, open_ports, ip, args):
    """SSH analysis — returns (ssh_report, output_lines)."""
    lines: list[str] = []
    ssh_report = None
    ssh_config = SshAnalysisConfig(timeout_seconds=args.ssh_timeout)
    candidate_ports = filter_ssh_ports(target, open_ports, config=ssh_config)
    if candidate_ports:
        ssh_report = analyze_ssh_services(target, candidate_ports, config=ssh_config)
        lines.append(f"\n  --- SSH ---")
        for r in sorted(ssh_report.results, key=lambda x: x.port):
            prefix = f"  {ip} {r.port}/ssh"
            if not r.success:
                lines.append(f"{prefix} -> fail error={r.error}")
                continue
            lines.append(f"{prefix} -> ok banner={r.banner} host_key={r.host_key_type} fingerprint={r.host_key_fingerprint}")
            if r.kex_algorithms:
                lines.append(f"    kex: {', '.join(r.kex_algorithms)}")
            if r.host_key_algorithms:
                lines.append(f"    host_key_algs: {', '.join(r.host_key_algorithms)}")
            if r.ciphers_c2s:
                lines.append(f"    ciphers_c2s: {', '.join(r.ciphers_c2s)}")
            if r.ciphers_s2c:
                lines.append(f"    ciphers_s2c: {', '.join(r.ciphers_s2c)}")
            if r.macs_c2s:
                lines.append(f"    macs_c2s: {', '.join(r.macs_c2s)}")
            if r.macs_s2c:
                lines.append(f"    macs_s2c: {', '.join(r.macs_s2c)}")
    return ssh_report, lines


def _run_tls(target, open_ports, ip, args, on_progress=None):
    """TLS analysis — returns (tls_report, output_lines)."""
    lines: list[str] = []
    tls_config = TlsAnalysisConfig(
        timeout_seconds=args.tls_timeout,
        enumerate_ciphers=not getattr(args, "no_tls_enum", False),
        max_ciphers_per_version=getattr(args, "tls_max_ciphers", 50),
        enum_timeout_seconds=getattr(args, "tls_enum_timeout", 4.0),
        enum_max_workers=getattr(args, "tls_enum_workers", 4),
        on_progress=on_progress,
    )
    tls_report = analyze_tls_services(target, open_ports, config=tls_config)
    lines.append(f"\n  --- TLS ---")
    # Group results by port for cleaner output
    by_port: dict[int, list] = {}
    for r in tls_report.results:
        by_port.setdefault(r.port, []).append(r)
    for port in sorted(by_port):
        results = by_port[port]
        ok_results = [r for r in results if r.success]
        fail_results = [r for r in results if not r.success]
        if ok_results:
            lines.append(f"  {ip} {port}/tls -> {len(ok_results)} cipher(s)")
            for r in ok_results:
                lines.append(f"    {r.tls_version} {r.cipher_name} bits={r.cipher_bits}")
        for r in fail_results:
            lines.append(f"  {ip} {port}/tls -> fail error={r.error}")
    return tls_report, lines


def _run_starttls(target, open_ports, ip, args, nmap_extra_ports=None):
    """STARTTLS analysis — returns (starttls_report, output_lines)."""
    lines: list[str] = []
    # Merge static defaults with nmap-discovered STARTTLS ports
    from discovery_module.starttls_analysis import DEFAULT_STARTTLS_PORTS
    service_ports = {**DEFAULT_STARTTLS_PORTS}
    if nmap_extra_ports:
        for port, svc in nmap_extra_ports.items():
            if port not in service_ports:
                service_ports[port] = svc
    starttls_config = StarttlsAnalysisConfig(
        timeout_seconds=args.starttls_timeout,
        xmpp_domain=args.xmpp_domain,
        service_ports=service_ports,
    )
    starttls_report = analyze_starttls_services(target, open_ports, config=starttls_config)
    lines.append(f"\n  --- STARTTLS ---")
    for r in sorted(starttls_report.results, key=lambda x: x.port):
        prefix = f"  {ip} {r.port}/starttls ({r.service})"
        if not r.success:
            lines.append(f"{prefix} -> fail error={r.error}")
        else:
            lines.append(f"{prefix} -> ok tls={r.tls_version} cipher={r.cipher_name} bits={r.cipher_bits}")
    return starttls_report, lines


def _run_db_crypto(target, open_ports, ip, args, nmap_extra_ports=None):
    """DB crypto analysis — returns (db_crypto_report, output_lines)."""
    lines: list[str] = []
    extra = _parse_extra_service_ports(args.extra_db_ports) if args.extra_db_ports else {}
    # Merge: static defaults + CLI extras + nmap-discovered ports
    service_ports = {**DEFAULT_DB_CRYPTO_PORTS}
    if extra:
        service_ports.update(extra)
    if nmap_extra_ports:
        # nmap-discovered ports that aren't already covered
        for port, svc in nmap_extra_ports.items():
            if port not in service_ports:
                service_ports[port] = svc
    db_crypto_config = DatabaseCryptoAnalysisConfig(
        timeout_seconds=args.db_crypto_timeout,
        service_ports=service_ports,
    )
    db_crypto_report = analyze_db_crypto_services(target, open_ports, config=db_crypto_config)
    lines.append(f"\n  --- DB_CRYPTO ---")
    for r in sorted(db_crypto_report.results, key=lambda x: x.port):
        prefix = f"  {ip} {r.port}/{r.service}"
        if not r.success:
            lines.append(f"{prefix} -> fail error={r.error}")
        else:
            lines.append(f"{prefix} -> ok tls={r.tls_version} supports_tls={r.supports_tls}")
    return db_crypto_report, lines


def _run_mqtt(target, open_ports, ip, args, nmap_extra_ports=None):
    """MQTT analysis — returns (mqtt_report, output_lines)."""
    lines: list[str] = []
    mqtts_ports_list = list(_parse_ports(args.mqtts_ports))
    mqtt_ports_list = [1883]
    extra = _parse_extra_service_ports(args.extra_mqtt_ports) if args.extra_mqtt_ports else {}
    for port, svc in extra.items():
        if svc == "mqtts":
            mqtts_ports_list.append(port)
        else:
            mqtt_ports_list.append(port)
    # Add nmap-discovered MQTT ports
    if nmap_extra_ports:
        for port, svc in nmap_extra_ports.items():
            if port not in mqtt_ports_list and port not in mqtts_ports_list:
                mqtt_ports_list.append(port)
    mqtt_config = MqttAnalysisConfig(
        timeout_seconds=args.mqtt_timeout,
        mqtt_ports=tuple(sorted(set(mqtt_ports_list))),
        mqtts_ports=tuple(sorted(set(mqtts_ports_list))),
    )
    mqtt_report = analyze_mqtt_services(target, open_ports, config=mqtt_config)
    lines.append(f"\n  --- MQTT ---")
    for r in sorted(mqtt_report.results, key=lambda x: x.port):
        prefix = f"  {ip} {r.port}/{r.service}"
        if r.success:
            if r.service == "mqtts":
                lines.append(f"{prefix} -> ok tls={r.tls_version} cipher={r.cipher_name} bits={r.cipher_bits}")
            else:
                lines.append(f"{prefix} -> ok connack={r.connack_code}")
        else:
            lines.append(f"{prefix} -> fail error={r.error}")
    return mqtt_report, lines


def _other_config(args) -> OtherServicesConfig:
    return OtherServicesConfig(
        timeout_seconds=args.other_timeout,
        retries=args.other_retries,
        snmp_community=args.snmp_community,
    )


def _run_dns(target, open_ports, ip, args, udp_classified=None):
    """DNS analysis (UDP 53, TCP 53) — returns (report, output_lines)."""
    lines: list[str] = []
    dns_ports: list[Tuple[str, int]] = []
    if udp_classified and udp_classified.service_map:
        for p in udp_classified.service_map.get("dns", []):
            dns_ports.append(("udp", p))
        for p in udp_classified.unclassified:
            if p == 53:
                dns_ports.append(("udp", p))
    if not dns_ports:
        dns_ports = [("udp", 53)]
    if 53 in open_ports:
        dns_ports.append(("tcp", 53))
    dns_ports = list(dict.fromkeys(dns_ports))
    report = analyze_other_services(target, dns_ports, config=_other_config(args))
    lines.append(f"\n  --- DNS ---")
    for r in sorted(report.results, key=lambda x: (x.protocol, x.port)):
        prefix = f"  {ip} {r.protocol}/{r.port} {r.service}"
        lines.append(f"{prefix} -> {'ok' if r.success else f'fail error={r.error}'}")
    return report, lines


def _run_snmp(target, open_ports, ip, args, udp_classified=None):
    """SNMP analysis (UDP 161) — returns (report, output_lines)."""
    lines: list[str] = []
    snmp_ports: list[Tuple[str, int]] = []
    if udp_classified and udp_classified.service_map:
        for p in udp_classified.service_map.get("snmp", []):
            snmp_ports.append(("udp", p))
        for p in udp_classified.unclassified:
            if p == 161:
                snmp_ports.append(("udp", p))
    if not snmp_ports:
        snmp_ports = [("udp", 161)]
    snmp_ports = list(dict.fromkeys(snmp_ports))
    report = analyze_other_services(target, snmp_ports, config=_other_config(args))
    lines.append(f"\n  --- SNMP (community={args.snmp_community}) ---")
    for r in sorted(report.results, key=lambda x: (x.protocol, x.port)):
        prefix = f"  {ip} {r.protocol}/{r.port} {r.service}"
        if r.success:
            meta = r.metadata
            lines.append(f"{prefix} -> ok version={meta.get('snmp_version', '?')} community={meta.get('community', '?')}")
        else:
            lines.append(f"{prefix} -> fail error={r.error}")
    return report, lines


def _run_rdp(target, open_ports, ip, args):
    """RDP (TCP 3389) and DoT (TCP 853) analysis — returns (report, output_lines)."""
    lines: list[str] = []
    rdp_ports = [("tcp", p) for p in open_ports if p in (3389, 853)]
    if not rdp_ports:
        return OtherServicesReport(target=target), []
    report = analyze_other_services(target, rdp_ports, config=_other_config(args))
    lines.append(f"\n  --- RDP ---")
    for r in sorted(report.results, key=lambda x: (x.protocol, x.port)):
        prefix = f"  {ip} {r.protocol}/{r.port} {r.service}"
        if r.success:
            meta = r.metadata
            sec = meta.get("rdp_security", "?")
            tls = f" tls={r.tls_version}" if r.tls_version else ""
            lines.append(f"{prefix} -> ok security={sec}{tls}")
        else:
            lines.append(f"{prefix} -> fail error={r.error}")
    return report, lines


def _run_smb(target, open_ports, ip, args):
    """SMB analysis — returns (smb_report, output_lines)."""
    lines: list[str] = []
    smb_ports = tuple(p for p in open_ports if p in (139, 445))
    if not smb_ports:
        return None, lines
    smb_timeout = getattr(args, "smb_timeout", 5.0)
    smb_report = analyze_smb(str(target.value), ports=smb_ports, timeout=smb_timeout)
    lines.append(f"\n  --- SMB ---")
    for r in sorted(smb_report.results, key=lambda x: x.port):
        prefix = f"  {ip} tcp/{r.port} smb"
        if r.success:
            flags = []
            if r.smb1_supported:
                flags.append("SMBv1=ENABLED")
            if r.max_dialect:
                flags.append(f"max={r.max_dialect}")
            flags.append(f"signing={'required' if r.signing_required else 'optional'}")
            lines.append(f"{prefix} -> ok {' '.join(flags)}")
        else:
            lines.append(f"{prefix} -> no_response")
    return smb_report, lines


def _run_vpn(target, open_ports, ip, args, udp_classified=None):
    """VPN analysis — returns (vpn_report, output_lines)."""
    lines: list[str] = []
    vpn_udp_ports = _parse_ports(args.vpn_udp_ports)
    vpn_config = VpnAnalysisConfig(
        timeout_seconds=args.vpn_timeout,
        udp_retries=args.vpn_udp_retries,
        udp_ports=vpn_udp_ports,
        enumerate_suites=not getattr(args, "no_vpn_enum", False),
    )
    service_ports = vpn_config.service_ports or DEFAULT_VPN_PORTS
    vpn_ports: list[Tuple[str, int]] = []
    for port in open_ports:
        key: Tuple[str, int] = ("tcp", port)
        if key in service_ports:
            vpn_ports.append(key)
    # Use classified UDP data when available
    if udp_classified and udp_classified.service_map:
        for svc in ("ike", "openvpn", "wireguard"):
            for p in udp_classified.service_map.get(svc, []):
                key = ("udp", p)
                if key not in vpn_ports:
                    vpn_ports.append(key)
    # Always include the CLI-specified VPN UDP ports as well
    for port in vpn_udp_ports:
        key = ("udp", port)
        if key in service_ports and key not in vpn_ports:
            vpn_ports.append(key)
    vpn_report = analyze_vpn_services(target, vpn_ports, config=vpn_config)
    lines.append(f"\n  --- VPN ---")
    for r in sorted(vpn_report.results, key=lambda x: (x.protocol, x.port)):
        prefix = f"  {ip} {r.protocol}/{r.port} {r.service}"
        if r.success:
            proposals = r.metadata.get("proposals", "") if r.metadata else ""
            suite_count = r.metadata.get("accepted_suite_count", "") if r.metadata else ""
            if proposals:
                lines.append(f"{prefix} -> ok ({suite_count} suite(s))")
                for suite in proposals.split(";"):
                    lines.append(f"    {suite.strip()}")
            else:
                lines.append(f"{prefix} -> ok")
            if r.metadata:
                ike_ver = r.metadata.get("ike_version", "")
                if ike_ver:
                    lines.append(f"    ike_version: {ike_ver}")
        else:
            lines.append(f"{prefix} -> fail error={r.error}")
    return vpn_report, lines


def _resolve_udp_scan_ports(args: argparse.Namespace) -> Optional[list[int]]:
    """Return the list of UDP ports to scan based on --udp-scan-mode.

    Returns None when mode is 'all' (meaning scan 1-65535, the default
    for scan_udp_ports).
    """
    mode = getattr(args, "udp_scan_mode", "all")
    if mode == "all":
        return None  # scan_udp_ports defaults to 1-65535
    if mode == "top1000":
        return list(TOP_1000_UDP_PORTS)
    if mode == "custom":
        raw = getattr(args, "udp_scan_ports", None)
        if not raw:
            raise ValueError("--udp-scan-mode=custom requires --udp-scan-ports")
        return _parse_ports(raw)
    # mode == "skip" handled by caller
    return []


def _run_udp(target, ip, args, on_progress=None):
    """UDP two-phase pipeline — returns (udp_report, classification_report, output_lines).

    Phase 1 — Discovery: scan_udp_ports() probes every port for
    reachability (open / closed / open|filtered).
    Phase 2 — Classification: classify_udp_services() sends protocol-
    specific payloads to candidate ports (open + open|filtered) to
    identify what service is listening.

    The old four-probe scan_udp_probes() is also run for backwards
    compatibility so that existing UDP-report consumers still work.
    """
    lines: list[str] = []

    # Phase 0 — resolve which ports to scan
    udp_scan_ports = _resolve_udp_scan_ports(args)

    # Phase 1 — Discovery
    discovery_config = UdpDiscoveryConfig(
        timeout_seconds=getattr(args, "udp_scan_timeout", 2.0),
        retries=getattr(args, "udp_scan_retries", 1),
        max_workers=getattr(args, "udp_scan_workers", 200),
        max_open_filtered=getattr(args, "udp_scan_max_open_filtered", 500),
    )
    discovery_report = scan_udp_ports(
        target,
        ports=udp_scan_ports,
        config=discovery_config,
        on_progress=on_progress,
    )

    lines.append(f"\n  --- UDP DISCOVERY ---")
    lines.append(
        f"  scanned={len(discovery_report.scanned_ports)} "
        f"open={len(discovery_report.open_ports)} "
        f"open|filtered={len(discovery_report.open_filtered_ports)} "
        f"closed={len(discovery_report.closed_ports)}"
    )
    if discovery_report.open_filtered_capped:
        lines.append(
            f"  [!] open|filtered capped at {discovery_config.max_open_filtered} "
            f"(host may be dropping ICMP)"
        )
    if discovery_report.open_ports:
        lines.append(f"  open ports: {discovery_report.open_ports}")

    # Phase 2 — Classification
    candidate_ports = sorted(set(
        discovery_report.open_ports + discovery_report.open_filtered_ports
    ))
    classification_report = None

    if candidate_ports:
        classify_config = UdpClassificationConfig(
            timeout_seconds=args.udp_timeout,
            retries=args.udp_retries,
            max_workers=min(60, len(candidate_ports)),
        )
        classification_report = classify_udp_services(
            target,
            candidate_ports,
            config=classify_config,
            on_progress=on_progress,
        )

        lines.append(f"\n  --- UDP CLASSIFICATION ---")
        lines.append(
            f"  classified={len(classification_report.classified)} "
            f"unclassified={len(classification_report.unclassified)}"
        )
        for cp in classification_report.classified:
            lines.append(f"  {ip} udp/{cp.port} -> {cp.service}")
        if classification_report.service_map:
            lines.append(f"  service_map: {dict(classification_report.service_map)}")

    # Also run legacy probes for backwards compatibility
    legacy_config = UdpScanConfig(
        timeout_seconds=args.udp_timeout,
        retries=args.udp_retries,
    )
    legacy_report = scan_udp_probes(target, probes=default_udp_probes(), config=legacy_config)
    lines.append(f"\n  --- UDP LEGACY PROBES ---")
    for r in legacy_report.results:
        lines.append(f"  {r.probe.name}:{r.probe.port} -> {r.status}")

    return discovery_report, classification_report, legacy_report, lines


def _run_quic(target, ip, args, udp_classified=None):
    """QUIC analysis (UDP) — returns (quic_report, output_lines).

    Uses classified UDP ports when available, falls back to CLI-specified ports.
    """
    lines: list[str] = []
    quic_ports_set: set[int] = set(_parse_ports(args.quic_udp_ports))
    # Add any ports the classifier identified as QUIC
    if udp_classified and udp_classified.service_map:
        for p in udp_classified.service_map.get("quic", []):
            quic_ports_set.add(p)
    quic_ports = sorted(quic_ports_set)
    quic_config = QuicAnalysisConfig(
        timeout_seconds=args.quic_timeout,
        retries=args.quic_retries,
        min_datagram_size=args.quic_min_size,
    )
    quic_report = analyze_quic_services(target, quic_ports, config=quic_config)
    lines.append(f"\n  --- QUIC ---")
    for r in sorted(quic_report.results, key=lambda x: x.port):
        prefix = f"  {ip} udp/{r.port} quic"
        if r.success:
            lines.append(f"{prefix} -> ok versions={r.versions}")
        else:
            lines.append(f"{prefix} -> fail error={r.error}")
    return quic_report, lines


# ── IANA standard VPN UDP ports ──────────────────────────────────────
# Mapping of well-known IANA UDP ports to VPN service names.
# Used ONLY by the nmap-based evidence injection (when nmap detects
# the port as open/open|filtered but service name is unknown).
_IANA_VPN_UDP: Dict[int, str] = {51820: "wireguard", 1194: "openvpn"}


def scan_single_ip(
    ip: str,
    modules: list[str],
    args: argparse.Namespace,
    on_progress: Optional[Callable[[str], None]] = None,
) -> dict:
    """Run the full pipeline for one IP, parallelising independent modules.

    All output is collected in ``results["output_lines"]`` rather than
    printed directly so that callers can flush it atomically (no
    interleaving when multiple IPs run in parallel).

    Parameters
    ----------
    on_progress : callable, optional
        If provided, called with a short description string after each
        meaningful milestone (port scanned, module completed, etc.).
        Used by :class:`ActivityTimeout` to reset the inactivity clock.

    Dependency graph (→ = must wait):
        TCP scan (once!) ─→ [SSH, TLS, STARTTLS, DB_CRYPTO, MQTT, OTHER, VPN] in parallel
                                              ↓ wait all
                                         CERTIFICATE
        UDP probes ─→ QUIC          (parallel with everything above)
    """

    target = Target(value=ipaddress.IPv4Address(ip), kind="ip", source=ip)
    results: dict = {"ip": ip, "errors": 0}
    out: list[str] = []  # all output for this IP

    # ── Step 1: TCP + UDP + Nmap scans (concurrent) ────────────────────
    tcp_config = TcpScanConfig(
        timeout_seconds=args.tcp_timeout,
        max_workers=args.tcp_workers,
        phantom_check=not args.no_phantom,
    )
    scan_report: Optional[TcpScanReport] = None
    nmap_report: Optional[NmapScanReport] = None
    comparison: Optional[ScanComparisonReport] = None
    udp_discovery_report: Optional[UdpDiscoveryReport] = None
    udp_classification_report: Optional[UdpClassificationReport] = None
    udp_report = None  # legacy probe report (backwards compat)
    udp_lines: list[str] = []
    connect_duration_ms: float = 0.0

    need_tcp = "tcp" in modules or _needs_tcp(modules)
    need_udp = "udp" in modules and getattr(args, "udp_scan_mode", "all") != "skip"
    use_nmap = not getattr(args, "no_nmap", False) and nmap_is_available()

    # Build nmap config if needed
    nmap_config: Optional[NmapScanConfig] = None
    if use_nmap and need_tcp:
        nmap_config = NmapScanConfig(
            scan_type="full",
            timing_template=getattr(args, "nmap_timing", 4),
            service_detection=not getattr(args, "nmap_no_sV", False),
            os_detection=not getattr(args, "nmap_no_os", False),
            udp_scan=not getattr(args, "nmap_no_udp", False),
            udp_ports=getattr(args, "nmap_udp_ports", "53,161,500,1194,4500,51820"),
            timeout_seconds=getattr(args, "nmap_timeout", 600.0),
        )

    # ── Run all scan engines concurrently ──
    # Tick at the start so the watchdog knows we're alive.
    if on_progress:
        on_progress(f"scan-start {ip}")

    def _timed_connect_scan():
        """Run connect scan and measure wall-clock time."""
        _start = time.perf_counter()
        _report = scan_tcp_ports(target, config=tcp_config)
        _dur = (time.perf_counter() - _start) * 1000
        if on_progress:
            on_progress(f"tcp-scan-done {ip}")
        return _report, _dur

    def _timed_nmap_scan():
        """Run nmap scan and tick on completion."""
        _report = nmap_scan(target, config=nmap_config)
        if on_progress:
            on_progress(f"nmap-scan-done {ip}")
        return _report

    def _timed_udp_scan():
        """Run UDP two-phase pipeline and tick on completion."""
        _result = _run_udp(target, ip, args, on_progress=on_progress)
        if on_progress:
            on_progress(f"udp-scan-done {ip}")
        return _result

    scan_futures: dict = {}
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="scan") as pool:
        if need_tcp:
            scan_futures["tcp"] = pool.submit(_timed_connect_scan)
        if need_udp:
            scan_futures["udp"] = pool.submit(_timed_udp_scan)
        if nmap_config is not None:
            scan_futures["nmap"] = pool.submit(_timed_nmap_scan)

        # Wait for all scan engines with periodic heartbeat so that
        # ActivityTimeout doesn't fire during long nmap/UDP runs.
        _HEARTBEAT_INTERVAL = 60  # seconds between heartbeat ticks
        _pending = set(scan_futures.values())
        while _pending:
            done, _pending = concurrent.futures.wait(
                _pending, timeout=_HEARTBEAT_INTERVAL,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if not done and on_progress:
                # No engine finished yet — send heartbeat to keep watchdog alive
                on_progress(f"scan-heartbeat {ip}")

        # Collect results from completed futures
        for name, future in scan_futures.items():
            if name == "tcp":
                scan_report, connect_duration_ms = future.result()
            elif name == "udp":
                udp_discovery_report, udp_classification_report, udp_report, udp_lines = future.result()
            elif name == "nmap":
                nmap_report = future.result()

    open_ports = scan_report.open_ports if scan_report else []

    # ── Compare connect vs nmap and use UNION of ports ──
    if scan_report is not None and nmap_report is not None and nmap_report.nmap_available:
        comparison = compare_scans(
            scan_report, nmap_report,
            connect_duration_ms=connect_duration_ms,
        )
        # Use the merged (union) open ports for downstream analysis
        open_ports = comparison.merged_tcp_open

    # ── Strip phantom probe ports from downstream analysis ──
    # If phantom is detected, ports 65000-65049 appeared "open" only because
    # this host responds to every probe. Remove them so analysis modules don't
    # waste time trying SSH/TLS handshakes on those fake ports.
    if scan_report is not None and scan_report.phantom_detected:
        phantom_set = set(scan_report.phantom_probe_ports)
        open_ports = [p for p in open_ports if p not in phantom_set]

    results["open_ports"] = open_ports
    results["nmap_report"] = nmap_report
    results["comparison"] = comparison
    if on_progress:
        on_progress(f"scan-phase-done {ip} ports={len(open_ports)}")

    # Collect TCP results
    if scan_report is not None:
        connect_open = scan_report.open_ports
        out.append(f"  Connect scan open ports ({len(connect_open)}): {connect_open}")
        if scan_report.phantom_detected:
            out.append(f"  Phantom detected: {scan_report.phantom_details}")

    # Nmap results
    if nmap_report is not None and nmap_report.nmap_available:
        nmap_open = nmap_report.tcp_open
        out.append(f"  Nmap open TCP ports ({len(nmap_open)}): {sorted(nmap_open)}")
        if nmap_report.os_guess:
            out.append(f"  Nmap OS guess: {nmap_report.os_guess}")
        if nmap_report.error:
            out.append(f"  Nmap error: {nmap_report.error}")
    elif nmap_report is not None and not nmap_report.nmap_available:
        out.append("  Nmap: not available on this system")

    # Comparison summary
    if comparison is not None:
        out.append(f"  Scan concordance: {comparison.concordance_pct:.1f}%")
        if comparison.tcp_only_connect:
            out.append(f"  Only connect-scan: {sorted(comparison.tcp_only_connect)}")
        if comparison.tcp_only_nmap:
            out.append(f"  Only nmap: {sorted(comparison.tcp_only_nmap)}")
        out.append(f"  Merged open ports ({len(open_ports)}): {sorted(open_ports)}")

    # Collect UDP results
    if udp_lines:
        out.extend(udp_lines)

    # ── Step 2: Analysis modules (parallel where independent) ──────────
    #
    # Group A — all need only open_ports, run in parallel:
    #   SSH, TLS, STARTTLS, DB_CRYPTO, MQTT, OTHER, VPN
    # Group B — needs results from Group A:
    #   CERTIFICATE
    # Independent — already done or runs in parallel with Group A:
    #   QUIC

    ssh_report = None
    tls_report = None
    starttls_report = None
    db_crypto_report = None
    mqtt_report = None
    other_report = None
    vpn_report = None
    quic_report = None
    smb_report = None
    cert_report = None

    # Collect output lines per module in order for deterministic printing
    module_output: Dict[str, list[str]] = {}

    # ── Nmap-based service routing ─────────────────────────────────────
    # Use nmap -sV results to dynamically route non-standard ports to the
    # correct analysis module.  This eliminates the dependency on hardcoded
    # port→service maps and ensures that e.g. PostgreSQL on port 15432 or
    # SMTP on port 2525 get analysed correctly.
    nmap_routing = _build_service_ports_from_nmap(nmap_report, open_ports)
    if any(nmap_routing.values()):
        routed_summary = []
        for category, ports_dict in nmap_routing.items():
            if ports_dict:
                routed_summary.append(f"{category}: {ports_dict}")
        out.append(f"  Nmap service routing: {'; '.join(routed_summary)}")

    # Build tasks for the parallel executor
    futures: dict = {}
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="analysis") as pool:
        # TCP-dependent modules (only if there are open ports, except OTHER/VPN which probe UDP too)
        if "ssh" in modules and open_ports:
            futures["ssh"] = pool.submit(_run_ssh, target, open_ports, ip, args)
        if "tls" in modules and open_ports:
            futures["tls"] = pool.submit(_run_tls, target, open_ports, ip, args, on_progress=on_progress)
        if "starttls" in modules and open_ports:
            futures["starttls"] = pool.submit(
                _run_starttls, target, open_ports, ip, args,
                nmap_extra_ports=nmap_routing.get("starttls"),
            )
        if "db_crypto" in modules and open_ports:
            futures["db_crypto"] = pool.submit(
                _run_db_crypto, target, open_ports, ip, args,
                nmap_extra_ports=nmap_routing.get("db_crypto"),
            )
        if "mqtt" in modules and open_ports:
            futures["mqtt"] = pool.submit(
                _run_mqtt, target, open_ports, ip, args,
                nmap_extra_ports=nmap_routing.get("mqtt"),
            )
        if "dns" in modules:
            futures["dns"] = pool.submit(
                _run_dns, target, open_ports, ip, args,
                udp_classified=udp_classification_report,
            )
        if "snmp" in modules:
            futures["snmp"] = pool.submit(
                _run_snmp, target, open_ports, ip, args,
                udp_classified=udp_classification_report,
            )
        if "rdp" in modules and open_ports:
            futures["rdp"] = pool.submit(_run_rdp, target, open_ports, ip, args)
        if "vpn" in modules:
            futures["vpn"] = pool.submit(
                _run_vpn, target, open_ports, ip, args,
                udp_classified=udp_classification_report,
            )
        if "smb" in modules and open_ports:
            futures["smb"] = pool.submit(_run_smb, target, open_ports, ip, args)
        # QUIC uses classified UDP data when available
        if "quic" in modules:
            futures["quic"] = pool.submit(
                _run_quic, target, ip, args,
                udp_classified=udp_classification_report,
            )

        # Wait for all analysis modules with periodic heartbeat so that
        # ActivityTimeout doesn't fire during long-running modules
        # (STARTTLS, DB_CRYPTO, etc.) that don't have on_progress callbacks.
        _ANALYSIS_HEARTBEAT = 60  # seconds between heartbeat ticks
        _name_for_future = {id(f): n for n, f in futures.items()}
        _analysis_pending = set(futures.values())
        while _analysis_pending:
            done, _analysis_pending = concurrent.futures.wait(
                _analysis_pending, timeout=_ANALYSIS_HEARTBEAT,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if done:
                for fut in done:
                    name = _name_for_future[id(fut)]
                    report, lines = fut.result()
                    module_output[name] = lines
                    if on_progress:
                        on_progress(f"module-done {ip} {name}")
                    if name == "ssh":
                        ssh_report = report
                    elif name == "tls":
                        tls_report = report
                    elif name == "starttls":
                        starttls_report = report
                    elif name == "db_crypto":
                        db_crypto_report = report
                    elif name == "mqtt":
                        mqtt_report = report
                    elif name in ("dns", "snmp", "rdp"):
                        if other_report is None:
                            other_report = OtherServicesReport(target=target)
                        if report and report.results:
                            other_report.results.extend(report.results)
                    elif name == "vpn":
                        vpn_report = report
                    elif name == "quic":
                        quic_report = report
                    elif name == "smb":
                        smb_report = report
            elif on_progress:
                # No module finished yet — send heartbeat to keep watchdog alive
                on_progress(f"analysis-heartbeat {ip}")

    # Collect module output in deterministic order
    for mod_name in ["ssh", "tls", "starttls", "db_crypto", "mqtt", "dns", "snmp", "rdp", "vpn", "quic", "smb"]:
        out.extend(module_output.get(mod_name, []))

    # ── Step 2b: HTTP plaintext detection from nmap service routing ─────
    # For each port where nmap detected HTTP without TLS ("tunnel" != "ssl"),
    # inject a synthetic other_services result so the crypto analyzer
    # generates an HTTP-plaintext finding.
    plaintext_http_ports = nmap_routing.get("plaintext_http", {})
    if plaintext_http_ports:
        # Ports with successful TLS should not be flagged as plaintext
        tls_ok_ports: set[int] = set()
        if tls_report:
            tls_ok_ports = {r.port for r in tls_report.results if r.success}
        if other_report is None:
            other_report = OtherServicesReport(target=target)
        existing_other_ports = {
            (r.protocol, r.port) for r in other_report.results
        }
        http_count = 0
        for port in sorted(plaintext_http_ports):
            if port in tls_ok_ports:
                continue
            if ("tcp", port) in existing_other_ports:
                continue
            other_report.results.append(
                OtherServiceResult(
                    target=target,
                    service="http",
                    protocol="tcp",
                    port=port,
                    success=True,
                    tls_version=None,
                    cipher_name=None,
                    cipher_bits=None,
                    cert_pem=None,
                    cert_sha256=None,
                    response_hex=None,
                    metadata={"source": "nmap_service_detection"},
                    error=None,
                )
            )
            http_count += 1
        if http_count:
            out.append(f"\n  --- HTTP PLAINTEXT ---")
            out.append(f"  {ip} detected {http_count} plaintext HTTP port(s) via nmap: {sorted(plaintext_http_ports.keys())}")

    # ── Step 2b-ii: Plaintext TCP service injection (Telnet, VNC, etc.) ─
    # For services nmap identifies as plaintext (Telnet, VNC, RSYNC, etc.)
    # inject synthetic other_services results so the crypto analyzer
    # generates the appropriate plaintext finding from the KB.
    plaintext_tcp_ports = nmap_routing.get("plaintext_tcp", {})
    if plaintext_tcp_ports:
        tls_ok_ports_set: set[int] = set()
        if tls_report:
            tls_ok_ports_set = {r.port for r in tls_report.results if r.success}
        if other_report is None:
            other_report = OtherServicesReport(target=target)
        existing_other_ports_set = {
            (r.protocol, r.port) for r in other_report.results
        }
        plaintext_tcp_count = 0
        for port, canonical_svc in sorted(plaintext_tcp_ports.items()):
            if port in tls_ok_ports_set:
                continue
            if ("tcp", port) in existing_other_ports_set:
                continue
            # Use canonical_svc as the service name so detect_plaintext_service()
            # in the analyzer maps it correctly to the KB entry.
            other_report.results.append(
                OtherServiceResult(
                    target=target,
                    service=canonical_svc.lower().replace("-plaintext", "").replace("_", "-"),
                    protocol="tcp",
                    port=port,
                    success=True,
                    tls_version=None,
                    cipher_name=None,
                    cipher_bits=None,
                    cert_pem=None,
                    cert_sha256=None,
                    response_hex=None,
                    metadata={"source": "nmap_service_detection", "canonical_name": canonical_svc},
                    error=None,
                )
            )
            plaintext_tcp_count += 1
        if plaintext_tcp_count:
            out.append(f"\n  --- PLAINTEXT TCP SERVICES ---")
            out.append(
                f"  {ip} detected {plaintext_tcp_count} plaintext TCP service(s) via nmap: "
                f"{sorted(plaintext_tcp_ports.items())}"
            )

    # ── Step 2c: Nmap-based VPN detection for WireGuard/OpenVPN ────────
    # WireGuard and OpenVPN by design silently drop unauthenticated probes,
    # so our VPN scanner often returns success=False.  If nmap's UDP scan
    # identified the service, inject synthetic successful VPN results so the
    # crypto analyzer generates findings for these protocols.
    nmap_vpn_udp = nmap_routing.get("vpn_udp", {})
    if nmap_vpn_udp:
        # Build set of ports where VPN probe already succeeded
        vpn_ok_ports: set[int] = set()
        if vpn_report:
            vpn_ok_ports = {r.port for r in vpn_report.results if r.success}
        else:
            vpn_report = VpnAnalysisReport(target=target)

        vpn_inject_count = 0
        for port, svc in sorted(nmap_vpn_udp.items()):
            if port in vpn_ok_ports:
                continue
            vpn_report.results.append(
                VpnAnalysisResult(
                    target=target,
                    protocol="udp",
                    port=port,
                    service=svc,
                    success=True,
                    response_hex=None,
                    metadata={"source": "nmap_service_detection"},
                    error=None,
                )
            )
            vpn_inject_count += 1
        if vpn_inject_count:
            out.append(f"\n  --- VPN (nmap-detected) ---")
            out.append(f"  {ip} injected {vpn_inject_count} VPN service(s) via nmap: {nmap_vpn_udp}")

    # Also check nmap for open UDP VPN ports (51820, 1194) that were NOT
    # identified by service name — assume service by IANA port assignment.
    if nmap_report and nmap_report.nmap_available:
        vpn_ok_ports_final: set[int] = set()
        if vpn_report:
            vpn_ok_ports_final = {r.port for r in vpn_report.results if r.success}
        for port, svc in _IANA_VPN_UDP.items():
            if port in vpn_ok_ports_final:
                continue
            # Check if nmap detected this port as open or open|filtered
            if port in nmap_report.udp_open or port in nmap_report.udp_open_filtered:
                if vpn_report is None:
                    vpn_report = VpnAnalysisReport(target=target)
                vpn_report.results.append(
                    VpnAnalysisResult(
                        target=target,
                        protocol="udp",
                        port=port,
                        service=svc,
                        success=True,
                        response_hex=None,
                        metadata={"source": "nmap_udp_port_open"},
                        error=None,
                    )
                )
                out.append(f"  {ip} udp/{port} {svc} -> inferred from nmap open port (IANA)")

    # NOTE: _vpn_iana_always_probe was removed — injecting synthetic
    # VPN success for every host with open TCP ports caused massive
    # false-positives (WireGuard/OpenVPN on 15+ non-VPN hosts).
    # VPN detection now relies on:
    #   a) Real probe responses (IKE handshake, OpenVPN control)
    #   b) Nmap service detection (nmap_service_detection)
    #   c) Nmap open/open|filtered UDP port (nmap_udp_port_open)

    # ── Step 3: Certificate analysis (needs results from above) ────────
    if "certificate" in modules:
        sources = collect_certificate_sources(
            target,
            tls_results=tls_report.results if tls_report else [],
            starttls_results=starttls_report.results if starttls_report else [],
            db_crypto_results=db_crypto_report.results if db_crypto_report else [],
            mqtt_results=mqtt_report.results if mqtt_report else [],
            other_results=other_report.results if other_report else [],
        )
        cert_report = analyze_certificates(sources)
        if cert_report.results:
            out.append(f"\n  --- CERTIFICATES ---")
            for r in cert_report.results:
                prefix = f"  {ip} {r.protocol}/{r.port} {r.service}"
                if r.error:
                    out.append(f"{prefix} -> fail error={r.error}")
                else:
                    out.append(
                        f"{prefix} -> ok sig={r.signature_algorithm} key={r.public_key_type}"
                        f" bits={r.public_key_bits} expires={r.not_after}"
                    )

    # ── Collect all reports ────────────────────────────────────────────
    results["output_lines"] = out
    results["reports"] = {
        "tcp": scan_report,
        "udp": udp_report,
        "udp_discovery": udp_discovery_report,
        "udp_classification": udp_classification_report,
        "ssh": ssh_report,
        "tls": tls_report,
        "starttls": starttls_report,
        "db_crypto": db_crypto_report,
        "mqtt": mqtt_report,
        "other": other_report,
        "vpn": vpn_report,
        "quic": quic_report,
        "smb": smb_report,
        "certificate": cert_report,
    }
    return results


# ---------------------------------------------------------------------------
# Database persistence for a single IP
# ---------------------------------------------------------------------------

def persist_results(
    ip: str,
    scan_results: dict,
    modules: list[str],
    args: argparse.Namespace,
    db,
    scan_id: str,
) -> None:
    """Persist all results for a single IP into the database."""

    reports = scan_results["reports"]
    open_ports = scan_results.get("open_ports", [])

    host_id = db.upsert_host(
        scan_id=scan_id,
        ip_address=ip,
        hostname=None,
        alive=True,
    )

    # Upsert TCP open ports and build port_id map
    port_id_map: Dict[Tuple[str, int], str] = {}
    for port in open_ports:
        port_id_map[("tcp", port)] = db.upsert_port(
            scan_id=scan_id,
            host_id=host_id,
            protocol="tcp",
            port=port,
            status="open",
        )

    # Phantom
    tcp_report = reports.get("tcp")
    if tcp_report:
        db.insert_phantom(
            scan_id=scan_id,
            host_id=host_id,
            phantom_detected=tcp_report.phantom_detected,
            details=tcp_report.phantom_details,
        )

    # UDP ports — Phase 1: discovery (all scanned ports)
    udp_discovery = reports.get("udp_discovery")
    if udp_discovery:
        for port in udp_discovery.open_ports:
            port_id_map[("udp", port)] = db.upsert_port(
                scan_id=scan_id,
                host_id=host_id,
                protocol="udp",
                port=port,
                status="open",
            )
        for port in udp_discovery.open_filtered_ports:
            if ("udp", port) not in port_id_map:
                port_id_map[("udp", port)] = db.upsert_port(
                    scan_id=scan_id,
                    host_id=host_id,
                    protocol="udp",
                    port=port,
                    status="open|filtered",
                )

    # UDP ports — legacy probes (backwards compatibility)
    udp_report = reports.get("udp")
    if udp_report:
        for r in udp_report.results:
            if ("udp", r.probe.port) not in port_id_map:
                port_id_map[("udp", r.probe.port)] = db.upsert_port(
                    scan_id=scan_id,
                    host_id=host_id,
                    protocol="udp",
                    port=r.probe.port,
                    status=r.status,
                )

    # SSH
    ssh_report = reports.get("ssh")
    if ssh_report:
        for r in ssh_report.results:
            port_id = port_id_map.get(("tcp", r.port))
            if not port_id:
                continue
            db.insert_ssh_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=port_id,
                success=r.success,
                banner=r.banner,
                host_key_type=r.host_key_type,
                host_key_fingerprint=r.host_key_fingerprint,
                raw_host_key=None,
                kex_algorithms=r.kex_algorithms or [],
                host_key_algorithms=r.host_key_algorithms or [],
                ciphers_c2s=r.ciphers_c2s or [],
                ciphers_s2c=r.ciphers_s2c or [],
                macs_c2s=r.macs_c2s or [],
                macs_s2c=r.macs_s2c or [],
                compression_c2s=r.compression_c2s or [],
                compression_s2c=r.compression_s2c or [],
                error=r.error,
            )
            if r.banner:
                db.insert_banner(
                    scan_id=scan_id,
                    host_id=host_id,
                    port_id=port_id,
                    protocol="tcp",
                    service_hint="ssh",
                    banner=r.banner,
                )

    # TLS
    tls_report = reports.get("tls")
    if tls_report:
        for r in tls_report.results:
            port_id = port_id_map.get(("tcp", r.port))
            if not port_id:
                continue
            db.insert_tls_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=port_id,
                success=r.success,
                tls_version=r.tls_version,
                cipher_name=r.cipher_name,
                cipher_bits=r.cipher_bits,
                alpn=r.alpn,
                sni=None,
                cert_pem=r.cert_pem,
                cert_sha256=r.cert_sha256,
                error=r.error,
            )

    # STARTTLS
    starttls_report = reports.get("starttls")
    if starttls_report:
        for r in starttls_report.results:
            port_id = port_id_map.get(("tcp", r.port))
            if not port_id:
                continue
            db.insert_starttls_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=port_id,
                service=r.service,
                success=r.success,
                tls_version=r.tls_version,
                cipher_name=r.cipher_name,
                cipher_bits=r.cipher_bits,
                alpn=r.alpn,
                sni=None,
                cert_pem=r.cert_pem,
                cert_sha256=r.cert_sha256,
                error=r.error,
            )
            if r.banner:
                db.insert_banner(
                    scan_id=scan_id,
                    host_id=host_id,
                    port_id=port_id,
                    protocol="tcp",
                    service_hint=r.service,
                    banner=r.banner,
                )

    # DB Crypto
    db_crypto_report = reports.get("db_crypto")
    if db_crypto_report:
        for r in db_crypto_report.results:
            port_id = port_id_map.get(("tcp", r.port))
            if not port_id:
                continue
            db.insert_db_crypto_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=port_id,
                service=r.service,
                success=r.success,
                supports_tls=r.supports_tls,
                tls_version=r.tls_version,
                cipher_name=r.cipher_name,
                cipher_bits=r.cipher_bits,
                alpn=r.alpn,
                sni=None,
                cert_pem=r.cert_pem,
                cert_sha256=r.cert_sha256,
                error=r.error,
            )

    # VPN
    vpn_report = reports.get("vpn")
    if vpn_report:
        for r in vpn_report.results:
            pid = port_id_map.get((r.protocol, r.port))
            if not pid:
                pid = db.upsert_port(
                    scan_id=scan_id,
                    host_id=host_id,
                    protocol=r.protocol,
                    port=r.port,
                    status="open" if r.success else "closed",
                )
                port_id_map[(r.protocol, r.port)] = pid
            db.insert_vpn_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=pid,
                service=r.service,
                protocol=r.protocol,
                success=r.success,
                response_hex=r.response_hex,
                metadata=r.metadata,
                error=r.error,
            )

    # QUIC
    quic_report = reports.get("quic")
    if quic_report:
        for r in quic_report.results:
            pid = port_id_map.get(("udp", r.port))
            if not pid:
                pid = db.upsert_port(
                    scan_id=scan_id,
                    host_id=host_id,
                    protocol="udp",
                    port=r.port,
                    status="open" if r.success else "closed",
                )
                port_id_map[("udp", r.port)] = pid
            db.insert_quic_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=pid,
                success=r.success,
                versions=r.versions or [],
                response_hex=r.response_hex,
                error=r.error,
            )

    # MQTT
    mqtt_report = reports.get("mqtt")
    if mqtt_report:
        for r in mqtt_report.results:
            port_id = port_id_map.get(("tcp", r.port))
            if not port_id:
                continue
            db.insert_mqtt_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=port_id,
                service=r.service,
                success=r.success,
                tls_version=r.tls_version,
                cipher_name=r.cipher_name,
                cipher_bits=r.cipher_bits,
                cert_pem=r.cert_pem,
                cert_sha256=r.cert_sha256,
                connack_code=r.connack_code,
                response_hex=r.response_hex,
                error=r.error,
            )

    # Other services
    other_report = reports.get("other")
    if other_report:
        for r in other_report.results:
            pid = port_id_map.get((r.protocol, r.port))
            if not pid:
                pid = db.upsert_port(
                    scan_id=scan_id,
                    host_id=host_id,
                    protocol=r.protocol,
                    port=r.port,
                    status="open" if r.success else "closed",
                )
                port_id_map[(r.protocol, r.port)] = pid
            db.insert_other_service(
                scan_id=scan_id,
                host_id=host_id,
                port_id=pid,
                service=r.service,
                protocol=r.protocol,
                success=r.success,
                tls_version=r.tls_version,
                cipher_name=r.cipher_name,
                cipher_bits=r.cipher_bits,
                cert_pem=r.cert_pem,
                cert_sha256=r.cert_sha256,
                response_hex=r.response_hex,
                metadata=r.metadata,
                error=r.error,
            )

    # SMB
    smb_report = reports.get("smb")
    if smb_report:
        for r in smb_report.results:
            pid = port_id_map.get(("tcp", r.port))
            if not pid:
                pid = db.upsert_port(
                    scan_id=scan_id,
                    host_id=host_id,
                    protocol="tcp",
                    port=r.port,
                    status="open" if r.success else "closed",
                )
                port_id_map[("tcp", r.port)] = pid
            db.insert_smb_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=pid,
                success=r.success,
                smb1_supported=r.smb1_supported,
                dialects=r.dialects,
                signing_required=r.signing_required,
                signing_enabled=r.signing_enabled,
                max_dialect=r.max_dialect,
                error=r.error,
            )

    # Certificates
    cert_report = reports.get("certificate")
    if cert_report:
        for r in cert_report.results:
            port_id = port_id_map.get((r.protocol, r.port))
            if not port_id:
                continue
            db.insert_certificate_analysis(
                scan_id=scan_id,
                host_id=host_id,
                port_id=port_id,
                service=r.service,
                protocol=r.protocol,
                source=r.source,
                cert_pem=r.cert_pem,
                cert_sha256=r.cert_sha256,
                subject=r.subject,
                issuer=r.issuer,
                serial_number=r.serial_number,
                not_before=r.not_before,
                not_after=r.not_after,
                signature_algorithm=r.signature_algorithm,
                public_key_type=r.public_key_type,
                public_key_bits=r.public_key_bits,
                san=r.san,
                metadata=r.metadata,
                is_self_signed=r.is_self_signed,
                is_expired=r.is_expired,
                days_to_expiry=r.days_to_expiry,
                error=r.error,
            )

    # Nmap scan results
    nmap_report = scan_results.get("nmap_report")
    if nmap_report is not None and nmap_report.nmap_available:
        import json as _json

        nmap_scan_id = db.insert_nmap_scan(
            scan_id=scan_id,
            host_id=host_id,
            ip_address=ip,
            command_line=nmap_report.command_line or "",
            nmap_version="",
            scan_duration_ms=nmap_report.scan_duration_ms,
            os_guess=nmap_report.os_guess,
            os_matches=[
                {"name": m.name, "accuracy": m.accuracy}
                for m in (nmap_report.os_matches or [])
            ],
            error=nmap_report.error,
        )
        for pr in nmap_report.ports:
            db.insert_nmap_port(
                nmap_scan_id=nmap_scan_id,
                port=pr.port,
                protocol=pr.protocol,
                state=pr.state,
                service_name=pr.service_name,
                service_product=pr.service_product,
                service_version=pr.service_version,
                service_extra=pr.service_extra,
                service_tunnel=pr.service_tunnel,
            )

    # Scan comparison
    comparison = scan_results.get("comparison")
    if comparison is not None:
        db.insert_scan_comparison(
            scan_id=scan_id,
            host_id=host_id,
            ip_address=ip,
            tcp_both_open=sorted(comparison.tcp_both_open),
            tcp_only_connect=sorted(comparison.tcp_only_connect),
            tcp_only_nmap=sorted(comparison.tcp_only_nmap),
            tcp_filtered=sorted(comparison.tcp_filtered),
            udp_open=sorted(comparison.udp_open),
            udp_open_filtered=sorted(comparison.udp_open_filtered),
            merged_tcp_open=sorted(comparison.merged_tcp_open),
            concordance_pct=comparison.concordance_pct,
            connect_duration_ms=comparison.connect_duration_ms,
            nmap_duration_ms=comparison.nmap_duration_ms,
            os_guess=comparison.os_guess,
            connect_phantom=comparison.connect_phantom,
        )


# ---------------------------------------------------------------------------
# Topology mapping (global, runs once after all IPs)
# ---------------------------------------------------------------------------

def run_topology(db, scan_id: str) -> int:
    """Build topology from the current scan data in DB."""
    if not db:
        print("[WARN] Topology mapping requires a database connection.", file=sys.stderr)
        return 1

    hosts_rows = db.list_hosts(scan_id)
    ports_rows = db.list_ports(scan_id)
    vpn_rows = db.list_vpn_results(scan_id)

    hosts = [
        TopologyHost(
            host_id=row["id"],
            ip_address=row["ip_address"],
            hostname=row.get("hostname"),
        )
        for row in hosts_rows
    ]
    ports_by_host: Dict[str, list] = {}
    for row in ports_rows:
        ports_by_host.setdefault(row["host_id"], []).append(
            TopologyPort(protocol=row["protocol"], port=row["port"], status=row["status"])
        )
    vpn_results = [
        TopologyVpnResult(
            host_id=row["host_id"],
            service=row["service"],
            protocol=row["protocol"],
            metadata=row["metadata"],
        )
        for row in vpn_rows
    ]

    topo_report = build_topology(hosts, ports_by_host, vpn_results)

    print(f"\n  --- TOPOLOGY ---")
    print(f"  Segments: {len(topo_report.segments)} | Nodes: {len(topo_report.nodes)} | Edges: {len(topo_report.edges)}")

    # Map topology-layer IDs → DB-generated IDs
    seg_id_map: Dict[str, str] = {}
    for seg in topo_report.segments:
        db_seg_id = db.insert_topology_segment(
            scan_id=scan_id,
            cidr=seg.cidr,
            host_count=seg.host_count,
            metadata=seg.metadata,
        )
        seg_id_map[seg.segment_id] = db_seg_id

    node_id_map: Dict[str, str] = {}
    for node in topo_report.nodes:
        db_node_id = db.insert_topology_node(
            scan_id=scan_id,
            host_id=node.host_id,
            ip_address=node.ip_address,
            hostname=node.hostname,
            segment_id=seg_id_map.get(node.segment_id, node.segment_id),
            roles=node.roles,
            metadata=node.metadata,
        )
        node_id_map[node.node_id] = db_node_id

    for edge in topo_report.edges:
        db.insert_topology_edge(
            scan_id=scan_id,
            from_node_id=node_id_map.get(edge.from_node_id, edge.from_node_id),
            to_node_id=node_id_map.get(edge.to_node_id, edge.to_node_id),
            edge_type=edge.edge_type,
            metadata=edge.metadata,
        )
    return 0


# ---------------------------------------------------------------------------
# Crypto analysis (global, runs once after topology)
# ---------------------------------------------------------------------------

def _newest_kb_path() -> Optional[Path]:
    """Newest ``knowledge_base_<N>.json`` by NUMERIC version (so kb_10 > kb_6,
    not lexicographic), or None if none exist. Files such as
    ``knowledge_base_0_old.json`` are ignored — the digits must sit immediately
    before ``.json``."""
    import glob as _g
    import re as _re
    best: Optional[Path] = None
    best_n = -1
    for _p in _g.glob(str(PROJECT_ROOT / "knowledge_base_*.json")):
        _m = _re.search(r"knowledge_base_(\d+)\.json$", os.path.basename(_p))
        if _m and int(_m.group(1)) > best_n:
            best_n = int(_m.group(1))
            best = Path(_p)
    return best


def run_crypto_analysis(db, scan_id: str, kb_path: Optional[str] = None) -> int:
    """Run crypto analysis on the entire scan and persist findings to DB."""
    if not db:
        print("[WARN] Crypto analysis requires a database connection.", file=sys.stderr)
        return 1

    if kb_path:
        resolved_kb = Path(kb_path)
        if not resolved_kb.is_absolute():
            # Treat bare filenames as relative to PROJECT_ROOT
            resolved_kb = PROJECT_ROOT / resolved_kb
    else:
        # No explicit KB: use the newest by NUMERIC version — the SAME choice
        # main() records as the scan's kb_filename, so the findings' severities
        # and the report's advice always come from one and the same KB.
        resolved_kb = _newest_kb_path() or (PROJECT_ROOT / "knowledge_base_0.json")
    if not resolved_kb.exists():
        # Fallback: newest available KB (numeric)
        fallback = _newest_kb_path()
        if fallback:
            print(f"[WARN] KB file not found: {resolved_kb} — falling back to {fallback.name}",
                  file=sys.stderr)
            resolved_kb = fallback
        else:
            print(f"[WARN] KB file not found and no fallback available: {resolved_kb}",
                  file=sys.stderr)
            return 1

    try:
        analyzer = CryptoAnalyzer(db, kb_path=str(resolved_kb))
        run = analyzer.analyze(scan_id)
    except Exception as exc:
        print(f"[ERROR] Crypto analysis failed: {exc}", file=sys.stderr)
        return 1

    # ── summary ──
    print(f"\n  --- CRYPTO ANALYSIS ---")
    print(f"  Total algorithms found : {run.total_algorithms}")
    print(f"  Unique algorithms      : {run.unique_algorithms}")
    print(f"  Worst severity         : {run.worst_severity}")

    # severity breakdown
    by_status: Dict[str, list] = {}
    for f in run.findings:
        by_status.setdefault(f.kb_status or "unknown", []).append(f.canonical_name)
    for status in ("critical", "high", "medium", "low", "unknown"):
        names = by_status.get(status, [])
        if names:
            unique_names = sorted(set(names))
            print(f"    [{status:>8s}] {len(unique_names):>3d} — {', '.join(unique_names[:10])}"
                  + (" …" if len(unique_names) > 10 else ""))

    # persist
    try:
        run_id = analyzer.save(run)
        print(f"  Saved analysis run : {run_id}")
    except Exception as exc:
        print(f"[ERROR] Saving crypto analysis failed: {exc}", file=sys.stderr)
        return 1

    return 0


def _parse_inspection_targets(args) -> List[Dict[str, Any]]:
    """Normalize CLI args into a list of per-host inspection targets.

    Each target is a dict with keys ``ip``, ``username``, ``port``, ``key_path``,
    ``password``. Supports two sources:

    - ``--inspect-targets-json``: a JSON list where each host carries its OWN
      credentials (different keys/ports/users per host).
    - ``--inspect-ip``: one or more space/comma-separated IPs that all share the
      single ``--inspect-*`` credential set (convenience for a uniform infra).
    """
    raw_json = getattr(args, "inspect_targets_json", None)
    if raw_json:
        try:
            entries = json.loads(raw_json)
        except (ValueError, TypeError):
            print("[WARN] --inspect-targets-json is not valid JSON; skipping.", file=sys.stderr)
            return []
        targets: List[Dict[str, Any]] = []
        for entry in entries if isinstance(entries, list) else []:
            ip = str(entry.get("ip", "")).strip()
            if not ip:
                continue
            try:
                port = int(entry.get("port") or 22)
            except (ValueError, TypeError):
                port = 22
            targets.append({
                "ip": ip,
                "username": (entry.get("username") or "root").strip(),
                "port": port,
                "key_path": (entry.get("key_path") or None),
                "key_data": (entry.get("key_data") or None),
                "password": (entry.get("password") or None),
            })
        return targets

    if getattr(args, "inspect_ip", None):
        ips = [ip for ip in re.split(r"[\s,]+", str(args.inspect_ip).strip()) if ip]
        return [
            {
                "ip": ip,
                "username": getattr(args, "inspect_username", "root"),
                "port": getattr(args, "inspect_port", 22),
                "key_path": args.inspect_key_path,
                "password": args.inspect_password,
            }
            for ip in ips
        ]
    return []


def _run_credentialed_inspection(db, scan_id: str, args) -> int:
    """Run the optional upfront credentialed inspection for one or more hosts.

    Each host carries its own SSH credentials (see :func:`_parse_inspection_targets`).
    Logs into each host over SSH, enumerates services, resolves runtime versions,
    and persists the result so the report can validate remediations. Reuses the
    standalone inspection code path.
    """
    targets = _parse_inspection_targets(args)
    if not targets:
        return 0

    from host_inspection.runner import inspect_and_persist

    # Build the (ip -> [(proto, port), ...]) correlation map once for the whole scan.
    ports_by_ip: Dict[str, list] = {}
    try:
        id_to_ip = {h["id"]: h.get("ip_address") for h in db.list_hosts(scan_id)}
        for row in db.list_ports(scan_id):
            ip_addr = id_to_ip.get(row.get("host_id"))
            if ip_addr and row.get("port") is not None:
                ports_by_ip.setdefault(ip_addr, []).append(
                    ((row.get("protocol") or "tcp").lower(), int(row["port"]))
                )
    except Exception:
        ports_by_ip = {}

    errors = 0
    for target in targets:
        ip = target["ip"]
        if not target.get("key_path") and not target.get("key_data") and not target.get("password"):
            print(f"[WARN] Inspection target {ip} has no key/password; skipping.", file=sys.stderr)
            continue
        credentials = {
            "host": ip,
            "port": target.get("port", 22),
            "username": target.get("username", "root"),
            "key_path": target.get("key_path"),
            "key_data": target.get("key_data"),
            "password": target.get("password"),
        }
        print(f"\n  --- CREDENTIALED INSPECTION ({ip}) ---")
        try:
            summary = inspect_and_persist(db, scan_id, credentials, ports_by_ip.get(ip, []))
            if summary.get("reachable"):
                print(f"  Inspected {ip}: {summary['services']} services.")
            else:
                print(f"[WARN] Inspection of {ip} failed: {summary.get('error')}", file=sys.stderr)
                errors += 1
        except Exception as exc:
            print(f"[ERROR] Credentialed inspection of {ip} failed: {exc}", file=sys.stderr)
            errors += 1

    return 0 if errors == 0 else 1


# ---------------------------------------------------------------------------
# Celery orchestration helpers
# ---------------------------------------------------------------------------

def _namespace_to_dict(ns: argparse.Namespace) -> dict:
    """Convert argparse.Namespace to a JSON-serializable dict for Celery."""
    return vars(ns)


def _run_celery_orchestration(
    ips: list[str],
    modules: list[str],
    args: argparse.Namespace,
    db,
    scan_id: str,
) -> int:
    """Orchestrate distributed scanning via Celery.

    Sends one ``scan_ip_task`` per alive IP, waits for all to complete,
    then chains topology → crypto_analysis as global post-scan steps.

    Returns 0 on success, 1 on errors.
    """
    from celery import group, chain
    from tasks.scan_tasks import scan_ip_task
    from tasks.global_tasks import run_topology_task, run_crypto_analysis_task

    args_dict = _namespace_to_dict(args)
    db_dsn = args_dict.get("db_dsn")
    celery_timeout = getattr(args, "celery_timeout", 1200.0)

    # ── Phase 1: Distribute IP scans ──────────────────────────────────
    print(f"[CELERY] Dispatching {len(ips)} scan tasks to workers …", flush=True)
    t0 = time.perf_counter()

    task_group = group(
        scan_ip_task.s(ip, modules, args_dict, scan_id, db_dsn)
        for ip in ips
    )

    group_result = task_group.apply_async()

    # Wait for all IP scans to complete — but poll so a user "Stop" (status flips
    # to 'stopped' in the DB) actually REVOKES the in-flight/queued tasks instead
    # of letting them run to completion in the background.
    print(f"[CELERY] Waiting for {len(ips)} tasks (timeout={celery_timeout}s) …", flush=True)
    timed_out = False
    stopped = False

    def _scan_stopped() -> bool:
        try:
            row = db.get_scan_by_id(scan_id) if scan_id else None
            return bool(row) and row.get("status") in ("stopped", "cancelled")
        except Exception:
            return False

    poll_deadline = time.perf_counter() + float(celery_timeout)
    while not group_result.ready():
        if _scan_stopped():
            stopped = True
            print("[CELERY] Stop requested by user — revoking tasks …", flush=True)
            try:
                group_result.revoke(terminate=True, signal="SIGKILL")
            except Exception as exc:
                print(f"[WARN] Task revoke failed: {exc}", file=sys.stderr)
            break
        if time.perf_counter() > poll_deadline:
            timed_out = True
            print("[WARN] Celery group timed out.", file=sys.stderr)
            break
        time.sleep(3.0)

    if stopped:
        print("[CELERY] Scan stopped — skipping remaining tasks.", flush=True)
        try:
            db.update_scan_stats(scan_id, status="stopped")
        except Exception:
            pass
        return 1

    # Harvest results (all ready on success, partial on timeout).
    all_results = []
    for i, async_result in enumerate(group_result.results):
        try:
            if async_result.ready():
                all_results.append(async_result.result)
            else:
                all_results.append(
                    Exception(f"Task for IP {ips[i]} still running / not ready")
                )
        except Exception as inner_exc:
            all_results.append(inner_exc)

    scan_sec = time.perf_counter() - t0
    errors = 0
    total_ports = 0

    for result in all_results:
        if isinstance(result, Exception):
            print(f"[ERROR] Task exception: {result}", file=sys.stderr)
            errors += 1
            continue
        if isinstance(result, dict):
            ip = result.get("ip", "?")
            err = result.get("errors", 0)
            ports = result.get("open_ports", [])
            dur = result.get("duration_s", 0)
            total_ports += len(ports)
            if err:
                errors += err
                error_msg = result.get("error", "unknown")
                print(f"  {ip}: ERROR — {error_msg} ({dur:.1f}s)")
            else:
                print(f"  {ip}: {len(ports)} open ports ({dur:.1f}s)")

    timeout_note = " (PARTIAL — group timed out)" if timed_out else ""
    print(f"[CELERY] All IP scans done in {scan_sec:.1f}s — "
          f"{len(ips)} IPs, {total_ports} total open ports, {errors} errors{timeout_note}")

    # ── Phase 2: Global post-scan tasks (sequential) ──────────────────
    # Generous, budget-derived timeouts: crypto analysis is the deliverable, so a
    # short 300 s cap silently produced 0 findings on large/contended runs.
    global_timeout = max(600, min(int(celery_timeout), 1800))

    if _scan_stopped():
        print("[CELERY] Scan stopped — skipping global tasks.", flush=True)
        return 1

    if "topology" in modules and scan_id:
        print(f"[CELERY] Running topology task …", flush=True)
        try:
            topo_result = run_topology_task.delay(scan_id, db_dsn)
            topo = topo_result.get(timeout=global_timeout)
            if isinstance(topo, dict) and topo.get("status") != "ok":
                print(f"[WARN] Topology: {topo.get('error', 'unknown error')}", file=sys.stderr)
                errors += 1
            else:
                print(f"  Topology done ({topo.get('duration_s', '?')}s)")
        except Exception as exc:
            print(f"[ERROR] Topology task failed: {exc}", file=sys.stderr)
            errors += 1

    if "crypto_analysis" in modules and scan_id and not args.no_crypto_analysis and not _scan_stopped():
        kb_path = args.crypto_kb_path
        print(f"[CELERY] Running crypto analysis task …", flush=True)
        try:
            crypto_result = run_crypto_analysis_task.delay(scan_id, kb_path, db_dsn)
            crypto = crypto_result.get(timeout=global_timeout)
            if isinstance(crypto, dict) and crypto.get("status") != "ok":
                print(f"[WARN] Crypto analysis: {crypto.get('error', 'unknown error')}", file=sys.stderr)
                errors += 1
            else:
                print(f"  Crypto analysis done ({crypto.get('duration_s', '?')}s)")
        except Exception as exc:
            print(f"[ERROR] Crypto analysis task failed: {exc}", file=sys.stderr)
            errors += 1

    # Optional credentialed inspection (Flow 2): runs inline on the orchestrator
    # after crypto analysis, so its findings can be validated against each host's
    # detected runtime. Same behaviour as the non-distributed path.
    if (getattr(args, "inspect_targets_json", None) or getattr(args, "inspect_ip", None)) and db and scan_id:
        rc = _run_credentialed_inspection(db, scan_id, args)
        if rc != 0:
            errors += 1

    # ── Update scan stats ─────────────────────────────────────────────
    if db and scan_id:
        final_status = (
            "completed" if (not timed_out and errors == 0) else "completed_partial"
        )
        db.update_scan_stats(
            scan_id,
            tcp_open_count=total_ports,
            status=final_status,
        )

    print(f"\n[DONE] Celery scan finished. Errors: {errors}")
    return 0 if errors == 0 else 1


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    args = parse_args()

    # Resolve module list
    if "all" in args.modules:
        modules = list(ALL_MODULES)
    else:
        modules = list(args.modules)

    # Expand targets
    ips = expand_targets(args.targets)
    if not ips:
        print("[ERROR] No valid IPs after target expansion.", file=sys.stderr)
        return 1

    workers_ip = max(1, args.workers_ip)
    print(f"[INFO] Targets resolved: {len(ips)} IPs")
    print(f"[INFO] Modules: {', '.join(modules)}")
    if workers_ip > 1:
        print(f"[INFO] IP parallelism: {workers_ip} concurrent")

    # DB connection — opened early so the scan record is visible in the UI
    # immediately (before the potentially slow host-discovery step).
    db = database_from_env_configured(
        dsn_override=args.db_dsn,
        auto_setup=not args.no_db_auto_setup,
    )
    scan_id: Optional[str] = None
    if db:
        # Determine KB filename for this scan
        # Resolve the KB the SAME way run_crypto_analysis() does, so the scan
        # record's kb_filename matches the KB the findings are actually computed
        # with (otherwise the report enriches kb_N advice onto kb_0 severities).
        if args.crypto_kb_path:
            _kb_fname = os.path.basename(args.crypto_kb_path)
        else:
            _newest = _newest_kb_path()
            _kb_fname = _newest.name if _newest else "knowledge_base_0.json"
        scan_id = db.create_scan(
            target_input=", ".join(args.targets),
            scope_note=getattr(args, "scope_note", None) or None,
            tcp_scan_timeout=args.tcp_timeout,
            tcp_scan_workers=args.tcp_workers,
            phantom_check=not args.no_phantom,
            kb_filename=_kb_fname,
        )

    # ── Batch host discovery — filter down to alive hosts ─────────────
    if not getattr(args, "no_host_discovery", False):
        disc_timeout = getattr(args, "discovery_timeout", 2.0)
        print(f"[INFO] Host discovery running for {len(ips)} IPs …", flush=True)
        t0 = time.perf_counter()
        alive = discover_alive_hosts(ips, timeout=disc_timeout)
        disc_sec = time.perf_counter() - t0
        skipped = len(ips) - len(alive)
        print(f"[INFO] Host discovery done in {disc_sec:.1f}s: "
              f"{len(alive)} alive, {skipped} unreachable (skipped)")
        ips = [ip for ip in ips if ip in alive]
        if not ips:
            print("[WARN] No alive hosts found. Nothing to scan.")
            if db and scan_id:
                db.update_scan_stats(scan_id, tcp_open_count=0, status="completed")
                db.close()
            return 0
    print()

    # ── Celery distributed mode ──────────────────────────────────────
    if getattr(args, "use_celery", False):
        if not scan_id:
            print("[ERROR] Celery mode requires a database connection (--db-dsn).",
                  file=sys.stderr)
            return 1
        rc = _run_celery_orchestration(ips, modules, args, db, scan_id)
        if db:
            db.close()
        return rc

    # ── Local in-process mode (default — ThreadPoolExecutor) ─────────
    errors = 0
    all_results: list[dict] = []

    # Helper: print results for one IP (header + output_lines)
    def _print_ip_output(ip: str, scan_results: dict) -> None:
        lines: list[str] = [
            f"{'=' * 60}",
            f"  TARGET: {ip}",
            f"{'=' * 60}",
        ]
        lines.extend(scan_results.get("output_lines", []))
        lines.append("")  # blank line separator
        with _print_lock:
            print("\n".join(lines), flush=True)

    # --- Scan + persist per IP (DB writes are serialised via lock) ---
    _db_lock = threading.Lock()
    # Set (under _db_lock) once the per-IP loop is done. A worker that timed out
    # and was abandoned by _safe_scan may still finish later; from that point the
    # main thread owns the DB (global phases + close), so a late write would hit a
    # closed/at-that-moment-busy connection. The guard below makes it safe.
    _finalized = threading.Event()
    # IPs whose worker timed out and was abandoned by _safe_scan (guarded by
    # _db_lock). A timed-out worker that finishes LATER — even before the loop
    # ends — must not persist: the main thread counted it as an error and left it
    # out of all_results, so persisting its partial data would make the DB
    # inconsistent with the reported result. Skipping keeps the two in sync.
    _abandoned_ips: set = set()
    ip_timeout = getattr(args, "ip_timeout", 3600.0)
    stopped = False

    def _scan_stopped() -> bool:
        """Best-effort check whether the user requested a stop (web/CLI set the
        scan status to 'stopped'/'cancelled' in the DB).

        Guarded by the same lock as the per-IP writes because the psycopg2
        connection is shared across threads. Local mode can't kill in-flight IP
        threads, so this stops *launching* further IPs and skips the global
        (topology/crypto/inspection) phases — a real stop instead of the
        previous silent no-op (distributed mode already revokes tasks)."""
        if not (db and scan_id):
            return False
        try:
            with _db_lock:
                row = db.get_scan_by_id(scan_id)
            return bool(row) and row.get("status") in ("stopped", "cancelled")
        except Exception:
            return False

    def _scan_and_persist(ip: str) -> dict:
        """Scan a single IP, then persist under lock. Returns result dict."""
        scan_results = scan_single_ip(ip, modules, args)

        # Flush output atomically — no interleaving between IPs
        _print_ip_output(ip, scan_results)

        # DB persistence under lock (psycopg2 connections are not thread-safe).
        # Skip if the loop finalized (main owns the DB now) OR this IP was
        # abandoned on timeout (its result was discarded, so persisting its
        # partial data would desync the DB from all_results).
        if db and scan_id:
            with _db_lock:
                if not _finalized.is_set() and ip not in _abandoned_ips:
                    persist_results(ip, scan_results, modules, args, db, scan_id)

        return scan_results

    def _safe_scan(ip: str) -> Optional[dict]:
        """Run _scan_and_persist with a per-IP timeout that truly moves on.

        The worker runs in a DAEMON thread joined with the timeout. On timeout we
        record the IP in _abandoned_ips and return immediately: being a daemon it
        never blocks process exit, and the _abandoned_ips/_finalized guards in
        _scan_and_persist stop it from ever persisting (its result was discarded).
        Python cannot force-kill a thread, so a stuck worker still runs in the
        background until its own socket timeouts fire — but it can no longer hold
        up the scan loop, block the process, write to a closed DB, or desync the
        DB from the reported results."""
        holder: dict = {}

        def _run() -> None:
            try:
                holder["result"] = _scan_and_persist(ip)
            except Exception as exc:  # noqa: BLE001
                holder["error"] = exc

        worker = threading.Thread(target=_run, name=f"ip-{ip}", daemon=True)
        worker.start()
        worker.join(timeout=ip_timeout)

        if worker.is_alive():
            msg = f"TIMEOUT after {ip_timeout}s"
            print(f"[ERROR] {ip}: {msg}", file=sys.stderr)
            _print_ip_output(ip, {"output_lines": [f"  [ABORTED] {msg}"]})
            # Mark abandoned (under lock) so the still-running daemon skips its
            # persist — keeps the DB consistent with all_results / the error count.
            with _db_lock:
                _abandoned_ips.add(ip)
            return None
        if "error" in holder:
            exc = holder["error"]
            print(f"[ERROR] {ip}: {exc}", file=sys.stderr)
            _print_ip_output(ip, {"output_lines": [f"  [ABORTED] {exc}"]})
            return None
        return holder.get("result")

    if workers_ip == 1:
        # Sequential — one IP at a time
        for ip in ips:
            if _scan_stopped():
                stopped = True
                print("[STOP] Stop requested — halting scan.", file=sys.stderr)
                break
            result = _safe_scan(ip)
            if result is not None:
                all_results.append(result)
            else:
                errors += 1
    else:
        # Parallel IP scanning
        with ThreadPoolExecutor(max_workers=workers_ip, thread_name_prefix="ip") as pool:
            future_to_ip = {pool.submit(_safe_scan, ip): ip for ip in ips}
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    result = future.result()
                    if result is not None:
                        all_results.append(result)
                    else:
                        errors += 1
                except Exception as exc:
                    print(f"[ERROR] {ip}: {exc}", file=sys.stderr)
                    errors += 1
                # Honour a user stop: cancel not-yet-started IPs (in-flight
                # threads can't be killed, so they finish) and skip the rest.
                if not stopped and _scan_stopped():
                    stopped = True
                    print("[STOP] Stop requested — cancelling remaining IPs …",
                          file=sys.stderr)
                    for pending in future_to_ip:
                        pending.cancel()
                    break

    # The per-IP loop is done: from here the main thread owns the DB (global
    # phases + close), so any abandoned/timed-out worker that finishes late must
    # not touch it. Setting the flag under the lock closes the race with a worker
    # that is right now inside its own `with _db_lock` persist block.
    with _db_lock:
        _finalized.set()

    # Global phases (topology → crypto → inspection) run once, after all
    # per-IP scans. Skip them entirely if the user stopped the scan.
    if stopped:
        print("[STOP] Scan stopped — skipping topology/crypto/inspection.",
              file=sys.stderr)
    else:
        # Topology runs once, after all per-IP scans
        if "topology" in modules and db and scan_id:
            rc = run_topology(db, scan_id)
            if rc != 0:
                errors += 1

        # Crypto analysis runs once, after all per-IP scans (and after topology)
        if "crypto_analysis" in modules and db and scan_id and not args.no_crypto_analysis:
            rc = run_crypto_analysis(db, scan_id, args.crypto_kb_path)
            if rc != 0:
                errors += 1

        # Optional credentialed inspection (Flow 2): runs once, after crypto
        # analysis, so its findings can be validated against each host's runtime.
        if (getattr(args, "inspect_targets_json", None) or getattr(args, "inspect_ip", None)) and db and scan_id:
            rc = _run_credentialed_inspection(db, scan_id, args)
            if rc != 0:
                errors += 1

    # Update scan stats — report an HONEST final status:
    #   stopped           → user aborted the run
    #   completed_partial → finished but some IPs errored / timed out
    #   completed         → everything succeeded
    if db and scan_id:
        total_tcp_open = sum(len(r.get("open_ports", [])) for r in all_results)
        if stopped:
            final_status = "stopped"
        elif errors > 0:
            final_status = "completed_partial"
        else:
            final_status = "completed"
        db.update_scan_stats(
            scan_id,
            tcp_open_count=total_tcp_open,
            status=final_status,
        )
        db.close()

    print(f"\n[DONE] Scan finished. Errors: {errors}")
    # A user-requested stop is a non-zero exit (matching Celery mode) so
    # automation/CI can distinguish an aborted scan from a clean one.
    return 0 if (errors == 0 and not stopped) else 1


if __name__ == "__main__":
    sys.exit(main())
