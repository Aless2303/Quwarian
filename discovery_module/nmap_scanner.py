"""Nmap-based network scanner — SYN scan, service detection, OS detection, UDP scan.

Wraps the ``nmap`` binary and parses its XML output into structured Python
dataclasses that mirror the shapes used by the existing connect-scan pipeline.

Requires ``nmap`` to be installed and accessible on ``$PATH``.

Usage example::

    from discovery_module.nmap_scanner import NmapScanConfig, nmap_scan
    from discovery_module.target_parser import Target

    target = Target(value=ipaddress.IPv4Address("10.0.10.1"), kind="ip", source="10.0.10.1")
    report = nmap_scan(target, config=NmapScanConfig(scan_type="full"))
    print(report.tcp_open, report.os_guess)
"""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from xml.etree import ElementTree

from .target_parser import Target


# ---------------------------------------------------------------------------
# Type alias for a callable that runs shell commands (makes testing easy)
# ---------------------------------------------------------------------------
CommandRunner = Callable[[Sequence[str], float], "CommandRunResult"]


@dataclass(frozen=True)
class CommandRunResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float


def _default_command_runner(command: Sequence[str], timeout: float) -> CommandRunResult:
    """Execute *command* via ``subprocess.run`` and return a result."""
    start = time.perf_counter()
    completed = subprocess.run(
        list(command),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    duration_ms = (time.perf_counter() - start) * 1000
    return CommandRunResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr.strip(),
        duration_ms=duration_ms,
    )


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class NmapScanConfig:
    """Knobs that control *how* nmap is invoked.

    ``scan_type`` presets
    --------------------
    * ``"full"``  – TCP SYN (-sS) + service (-sV) + OS (-O) + UDP common ports.
    * ``"tcp"``   – TCP SYN only, all 65 535 ports (no service / OS / UDP).
    * ``"quick"`` – TCP SYN on top-1000 ports + service + OS.

    Every preset can be further tweaked via the individual flags.
    """

    scan_type: str = "full"          # "full" | "tcp" | "quick"

    # ── TCP ──
    tcp_syn_scan: bool = True        # -sS (requires root, falls back to -sT)
    tcp_ports: Optional[str] = None  # port specification (None → depends on preset)
    timing_template: int = 4         # -T<n> (0–5, default 4 = aggressive)

    # ── UDP ──
    udp_scan: bool = True            # -sU
    udp_ports: str = "53,67,68,69,123,161,162,443,500,514,1194,1701,4500,5353,51820"

    # ── Detection ──
    service_detection: bool = True   # -sV
    os_detection: bool = True        # -O

    # ── Extra nmap args (user-defined) ──
    extra_args: Sequence[str] = ()

    # ── Execution ──
    timeout_seconds: float = 600.0   # maximum wall-clock time for nmap
    nmap_path: Optional[str] = None  # explicit path to nmap binary (auto-detect if None)


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NmapPortResult:
    """One scanned port result as reported by nmap."""

    port: int
    protocol: str       # "tcp" | "udp"
    state: str          # "open" | "closed" | "filtered" | "open|filtered" | …
    service_name: Optional[str] = None       # e.g. "ssh", "http", "https"
    service_product: Optional[str] = None    # e.g. "OpenSSH"
    service_version: Optional[str] = None    # e.g. "8.9p1 Ubuntu 3ubuntu0.10"
    service_extra: Optional[str] = None      # extra info nmap reports
    service_tunnel: Optional[str] = None     # "ssl" if TLS-wrapped


@dataclass(frozen=True)
class NmapOsMatch:
    """One OS match guess returned by nmap ``-O``."""

    name: str         # e.g. "Linux 5.4 - 5.10"
    accuracy: int     # 0-100


@dataclass
class NmapScanReport:
    """Aggregated result of an nmap scan for a single target."""

    target: Target

    # Raw nmap invocation details
    command_line: str = ""
    nmap_version: str = ""
    scan_duration_ms: float = 0.0

    # Port results
    ports: List[NmapPortResult] = field(default_factory=list)

    # Convenience lists (derived from *ports*)
    tcp_open: List[int] = field(default_factory=list)
    tcp_closed: List[int] = field(default_factory=list)
    tcp_filtered: List[int] = field(default_factory=list)
    udp_open: List[int] = field(default_factory=list)
    udp_open_filtered: List[int] = field(default_factory=list)
    udp_closed: List[int] = field(default_factory=list)

    # OS detection
    os_matches: List[NmapOsMatch] = field(default_factory=list)
    os_guess: Optional[str] = None   # best-guess OS string

    # Service map: (protocol, port) → { service_name, product, version }
    service_map: Dict[Tuple[str, int], Dict[str, Optional[str]]] = field(
        default_factory=dict
    )

    # Error / warning details
    error: Optional[str] = None
    nmap_available: bool = True

    # Raw XML (kept for debugging / advanced use)
    xml_output: str = ""


# ---------------------------------------------------------------------------
# nmap binary detection
# ---------------------------------------------------------------------------

def find_nmap(explicit_path: Optional[str] = None) -> Optional[str]:
    """Return the absolute path to the nmap binary, or *None*."""
    if explicit_path:
        p = Path(explicit_path)
        return str(p) if p.exists() else None
    return shutil.which("nmap")


def nmap_is_available(explicit_path: Optional[str] = None) -> bool:
    """Quick check: is nmap accessible?"""
    return find_nmap(explicit_path) is not None


# ---------------------------------------------------------------------------
# Command-line builder
# ---------------------------------------------------------------------------

def _build_nmap_args(
    target_ip: str,
    config: NmapScanConfig,
    xml_path: str,
) -> List[str]:
    """Assemble the ``nmap`` argument list based on *config*."""
    nmap_bin = find_nmap(config.nmap_path) or "nmap"

    args: List[str] = [nmap_bin]

    # ── Timing ──
    args.append(f"-T{config.timing_template}")

    # ── TCP scan type ──
    if config.tcp_syn_scan:
        args.append("-sS")
    else:
        args.append("-sT")

    # ── TCP port spec ──
    if config.tcp_ports is not None:
        args.extend(["-p", config.tcp_ports])
    elif config.scan_type == "full" or config.scan_type == "tcp":
        args.extend(["-p", "1-65535"])
    # "quick" → nmap default (top 1000)

    # ── UDP ──
    if config.udp_scan:
        args.append("-sU")
        args.extend(["--top-ports", "0"])  # We specify ports ourselves
        # Append UDP port spec to existing -p (nmap understands T: and U: prefixes)
        # Rebuild -p with T: and U: prefix format
        # Remove prior -p and rebuild
        for i, a in enumerate(args):
            if a == "-p" and i + 1 < len(args):
                tcp_spec = args[i + 1]
                args[i + 1] = f"T:{tcp_spec},U:{config.udp_ports}"
                break
        # Remove the --top-ports 0 we added (it was a placeholder)
        if "--top-ports" in args:
            idx = args.index("--top-ports")
            args.pop(idx)  # --top-ports
            args.pop(idx)  # 0

    # ── Service detection ──
    if config.service_detection:
        args.append("-sV")

    # ── OS detection ──
    if config.os_detection:
        args.append("-O")
        args.append("--osscan-limit")  # only attempt when at least 1 open + 1 closed TCP port

    # ── Output ──
    args.extend(["-oX", xml_path])

    # ── Extra user-provided args ──
    args.extend(config.extra_args)

    # ── Target ──
    args.append(target_ip)

    return args


# ---------------------------------------------------------------------------
# XML parser
# ---------------------------------------------------------------------------

def _parse_nmap_xml(xml_text: str, target: Target) -> NmapScanReport:
    """Parse nmap XML output into an :class:`NmapScanReport`."""
    report = NmapScanReport(target=target, xml_output=xml_text)

    if not xml_text.strip():
        report.error = "Empty XML output from nmap"
        return report

    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as exc:
        report.error = f"XML parse error: {exc}"
        return report

    # Nmap meta info
    report.nmap_version = root.get("version", "")
    report.command_line = root.get("args", "")

    # Find the <host> element(s) — we expect exactly one for single-target scans
    hosts = root.findall("host")
    if not hosts:
        report.error = "No host element found in nmap XML"
        return report

    host_el = hosts[0]

    # ── Ports ──
    ports_el = host_el.find("ports")
    if ports_el is not None:
        for port_el in ports_el.findall("port"):
            protocol = port_el.get("protocol", "tcp")
            port_num = int(port_el.get("portid", "0"))

            state_el = port_el.find("state")
            state = state_el.get("state", "unknown") if state_el is not None else "unknown"

            service_el = port_el.find("service")
            svc_name = svc_product = svc_version = svc_extra = svc_tunnel = None
            if service_el is not None:
                svc_name = service_el.get("name")
                svc_product = service_el.get("product")
                svc_version = service_el.get("version")
                svc_extra = service_el.get("extrainfo")
                svc_tunnel = service_el.get("tunnel")

            port_result = NmapPortResult(
                port=port_num,
                protocol=protocol,
                state=state,
                service_name=svc_name,
                service_product=svc_product,
                service_version=svc_version,
                service_extra=svc_extra,
                service_tunnel=svc_tunnel,
            )
            report.ports.append(port_result)

            # Service map
            report.service_map[(protocol, port_num)] = {
                "service_name": svc_name,
                "product": svc_product,
                "version": svc_version,
                "extra": svc_extra,
                "tunnel": svc_tunnel,
            }

            # Bucket by state
            if protocol == "tcp":
                if state == "open":
                    report.tcp_open.append(port_num)
                elif state == "closed":
                    report.tcp_closed.append(port_num)
                elif state == "filtered":
                    report.tcp_filtered.append(port_num)
            elif protocol == "udp":
                if state == "open":
                    report.udp_open.append(port_num)
                elif state in ("open|filtered",):
                    report.udp_open_filtered.append(port_num)
                elif state == "closed":
                    report.udp_closed.append(port_num)

    # Sort for deterministic output
    report.tcp_open.sort()
    report.tcp_closed.sort()
    report.tcp_filtered.sort()
    report.udp_open.sort()
    report.udp_open_filtered.sort()
    report.udp_closed.sort()

    # ── OS detection ──
    os_el = host_el.find("os")
    if os_el is not None:
        for match_el in os_el.findall("osmatch"):
            name = match_el.get("name", "")
            accuracy = int(match_el.get("accuracy", "0"))
            report.os_matches.append(NmapOsMatch(name=name, accuracy=accuracy))
        if report.os_matches:
            best = max(report.os_matches, key=lambda m: m.accuracy)
            report.os_guess = best.name

    return report


# ---------------------------------------------------------------------------
# Main scan entry-point
# ---------------------------------------------------------------------------

def nmap_scan(
    target: Target,
    *,
    config: Optional[NmapScanConfig] = None,
    runner: Optional[CommandRunner] = None,
) -> NmapScanReport:
    """Run an nmap scan against *target* and return structured results.

    Parameters
    ----------
    target:
        The scan target (IPv4 address).
    config:
        Scan configuration.  Uses :class:`NmapScanConfig` defaults when *None*.
    runner:
        Callable that executes a shell command.  Injected for testing.
    """
    config = config or NmapScanConfig()
    runner = runner or _default_command_runner
    target_ip = str(target.value)

    # Quick guard: is nmap installed?
    nmap_bin = find_nmap(config.nmap_path)
    if not nmap_bin:
        return NmapScanReport(
            target=target,
            nmap_available=False,
            error="nmap binary not found on $PATH",
        )

    # Write XML to a temp file so nmap can produce it
    with tempfile.NamedTemporaryFile(
        suffix=".xml", prefix="nmap_", delete=False, mode="w"
    ) as tmp:
        xml_path = tmp.name

    try:
        cmd = _build_nmap_args(target_ip, config, xml_path)

        result = runner(cmd, config.timeout_seconds)

        # ── Auto-fallback: SYN scan needs root; retry with -sT ──
        if (
            result.returncode != 0
            and config.tcp_syn_scan
            and "root privileges" in result.stderr.lower()
        ):
            # Rebuild with connect-scan instead
            fallback_config = NmapScanConfig(
                scan_type=config.scan_type,
                tcp_syn_scan=False,           # ← -sT instead of -sS
                tcp_ports=config.tcp_ports,
                timing_template=config.timing_template,
                udp_scan=False,               # UDP also needs root
                udp_ports=config.udp_ports,
                service_detection=config.service_detection,
                os_detection=False,           # -O needs root
                extra_args=config.extra_args,
                timeout_seconds=config.timeout_seconds,
                nmap_path=config.nmap_path,
            )
            cmd = _build_nmap_args(target_ip, fallback_config, xml_path)
            result = runner(cmd, config.timeout_seconds)

        # Read the XML output
        xml_text = ""
        try:
            xml_text = Path(xml_path).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            pass

        report = _parse_nmap_xml(xml_text, target)
        report.scan_duration_ms = result.duration_ms
        report.command_line = " ".join(cmd)

        if result.returncode != 0 and not report.ports:
            report.error = (
                f"nmap exited with code {result.returncode}: "
                f"{result.stderr[:500]}"
            )

        return report

    except subprocess.TimeoutExpired:
        return NmapScanReport(
            target=target,
            error=f"nmap timed out after {config.timeout_seconds}s",
        )
    except Exception as exc:
        return NmapScanReport(
            target=target,
            error=f"nmap execution failed: {exc}",
        )
    finally:
        # Cleanup temp file
        try:
            Path(xml_path).unlink(missing_ok=True)
        except Exception:
            pass
