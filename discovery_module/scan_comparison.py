"""Compare connect-scan and nmap-scan results for the same target.

Produces a structured :class:`ScanComparisonReport` that highlights:
* **Agreement** — ports found open by both engines.
* **Only-connect** — ports the connect scan found but nmap missed.
* **Only-nmap** — ports nmap found but the connect scan missed.
* **State differences** — ports where both saw the port but disagree on state.
* **Extra nmap data** — service versions, OS guess, filtered ports.
* **Timing** — wall-clock duration of each engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .nmap_scanner import NmapScanReport
from .port_scanner import TcpScanReport
from .target_parser import Target


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PortDiscrepancy:
    """One port that differs between engines."""

    port: int
    protocol: str
    connect_state: Optional[str]   # "open" | "closed" | None (not scanned)
    nmap_state: Optional[str]      # "open" | "closed" | "filtered" | None


@dataclass
class ScanComparisonReport:
    """Side-by-side comparison of connect-scan vs nmap results."""

    target: Target

    # ── TCP agreement / discrepancies ──
    tcp_both_open: List[int] = field(default_factory=list)
    tcp_only_connect: List[int] = field(default_factory=list)
    tcp_only_nmap: List[int] = field(default_factory=list)
    tcp_state_diffs: List[PortDiscrepancy] = field(default_factory=list)

    # ── Filtered ports (nmap-exclusive concept) ──
    tcp_filtered: List[int] = field(default_factory=list)

    # ── UDP (nmap only — connect scan is TCP-only) ──
    udp_open: List[int] = field(default_factory=list)
    udp_open_filtered: List[int] = field(default_factory=list)

    # ── Merged open ports (union of both engines) ──
    merged_tcp_open: List[int] = field(default_factory=list)

    # ── Extra info from nmap ──
    os_guess: Optional[str] = None
    service_map: Dict[Tuple[str, int], Dict[str, Optional[str]]] = field(
        default_factory=dict
    )

    # ── Timing ──
    connect_duration_ms: float = 0.0
    nmap_duration_ms: float = 0.0

    # ── Concordance stats ──
    concordance_pct: float = 0.0     # % of ports on which both agree
    total_tcp_scanned: int = 0

    # ── Flags ──
    nmap_available: bool = True
    connect_phantom: bool = False


# ---------------------------------------------------------------------------
# Comparison logic
# ---------------------------------------------------------------------------

def compare_scans(
    connect_report: TcpScanReport,
    nmap_report: NmapScanReport,
    *,
    connect_duration_ms: float = 0.0,
) -> ScanComparisonReport:
    """Compare the two scan reports and return a structured comparison.

    Parameters
    ----------
    connect_report:
        Result from :func:`scan_tcp_ports`.
    nmap_report:
        Result from :func:`nmap_scan`.
    connect_duration_ms:
        Wall-clock time the connect scan took (the existing scanner doesn't
        measure this internally, so the caller should provide it).
    """
    target = connect_report.target
    result = ScanComparisonReport(target=target)

    result.nmap_available = nmap_report.nmap_available
    result.connect_phantom = connect_report.phantom_detected

    # ── Collect TCP sets ──
    connect_open: Set[int] = set(connect_report.open_ports)
    connect_closed: Set[int] = set(connect_report.closed_ports)
    nmap_open: Set[int] = set(nmap_report.tcp_open)
    nmap_closed: Set[int] = set(nmap_report.tcp_closed)
    nmap_filtered: Set[int] = set(nmap_report.tcp_filtered)

    # All TCP ports either engine saw
    all_tcp_ports = connect_open | connect_closed | nmap_open | nmap_closed | nmap_filtered

    # ── TCP agreement ──
    both_open = sorted(connect_open & nmap_open)
    only_connect = sorted(connect_open - nmap_open - nmap_filtered)
    only_nmap = sorted(nmap_open - connect_open)

    result.tcp_both_open = both_open
    result.tcp_only_connect = only_connect
    result.tcp_only_nmap = only_nmap
    result.tcp_filtered = sorted(nmap_filtered)

    # ── State differences (both saw the port but disagree) ──
    for port in sorted(all_tcp_ports):
        c_state = _port_state(port, connect_open, connect_closed)
        n_state = _port_state_nmap(port, nmap_open, nmap_closed, nmap_filtered)
        if c_state and n_state and c_state != n_state:
            # Only record if the port is interesting (at least one sees open/filtered)
            if c_state == "open" or n_state in ("open", "filtered"):
                result.tcp_state_diffs.append(
                    PortDiscrepancy(
                        port=port, protocol="tcp",
                        connect_state=c_state, nmap_state=n_state,
                    )
                )

    # ── Merged TCP open (union) ──
    result.merged_tcp_open = sorted(connect_open | nmap_open)

    # ── UDP (nmap only) ──
    result.udp_open = list(nmap_report.udp_open)
    result.udp_open_filtered = list(nmap_report.udp_open_filtered)

    # ── Extra nmap info ──
    result.os_guess = nmap_report.os_guess
    result.service_map = dict(nmap_report.service_map)

    # ── Timing ──
    result.connect_duration_ms = connect_duration_ms
    result.nmap_duration_ms = nmap_report.scan_duration_ms

    # ── Concordance ──
    # Defined as: (ports both agree on) / (total unique ports either saw as open)
    all_open_ports = connect_open | nmap_open
    if all_open_ports:
        agree = len(connect_open & nmap_open)
        result.concordance_pct = round(100.0 * agree / len(all_open_ports), 1)
    else:
        result.concordance_pct = 100.0  # both found nothing → perfect agreement

    result.total_tcp_scanned = len(all_tcp_ports)

    return result


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _port_state(
    port: int,
    open_set: Set[int],
    closed_set: Set[int],
) -> Optional[str]:
    if port in open_set:
        return "open"
    if port in closed_set:
        return "closed"
    return None


def _port_state_nmap(
    port: int,
    open_set: Set[int],
    closed_set: Set[int],
    filtered_set: Set[int],
) -> Optional[str]:
    if port in open_set:
        return "open"
    if port in closed_set:
        return "closed"
    if port in filtered_set:
        return "filtered"
    return None


def format_comparison_text(report: ScanComparisonReport) -> List[str]:
    """Format a :class:`ScanComparisonReport` into human-readable lines."""
    lines: List[str] = []
    lines.append("  --- SCAN COMPARISON (Connect vs Nmap) ---")

    if not report.nmap_available:
        lines.append("  [WARN] nmap not available — comparison skipped")
        return lines

    lines.append(
        f"  Concordance: {report.concordance_pct}%"
        f"  ({len(report.tcp_both_open)} ports agreed open)"
    )

    # Timing
    c_sec = report.connect_duration_ms / 1000
    n_sec = report.nmap_duration_ms / 1000
    lines.append(
        f"  Timing: connect={c_sec:.1f}s, nmap={n_sec:.1f}s"
    )

    if report.connect_phantom:
        lines.append("  [WARN] Connect scan detected phantom port behavior")

    # Open in both
    if report.tcp_both_open:
        lines.append(
            f"  Both open ({len(report.tcp_both_open)}): "
            f"{_port_list_str(report.tcp_both_open)}"
        )

    # Only connect
    if report.tcp_only_connect:
        lines.append(
            f"  Only Connect ({len(report.tcp_only_connect)}): "
            f"{_port_list_str(report.tcp_only_connect)}"
        )

    # Only nmap
    if report.tcp_only_nmap:
        lines.append(
            f"  Only Nmap ({len(report.tcp_only_nmap)}): "
            f"{_port_list_str(report.tcp_only_nmap)}"
        )

    # Filtered
    if report.tcp_filtered:
        lines.append(
            f"  Filtered ({len(report.tcp_filtered)}): "
            f"{_port_list_str(report.tcp_filtered)}"
        )

    # State diffs
    for diff in report.tcp_state_diffs[:20]:  # cap at 20 to avoid flooding
        lines.append(
            f"    port {diff.port}/{diff.protocol}: "
            f"connect={diff.connect_state}, nmap={diff.nmap_state}"
        )

    # UDP
    if report.udp_open or report.udp_open_filtered:
        udp_parts: List[str] = []
        if report.udp_open:
            udp_parts.append(f"open={_port_list_str(report.udp_open)}")
        if report.udp_open_filtered:
            udp_parts.append(f"open|filtered={_port_list_str(report.udp_open_filtered)}")
        lines.append(f"  UDP (nmap): {', '.join(udp_parts)}")

    # OS guess
    if report.os_guess:
        lines.append(f"  OS guess: {report.os_guess}")

    # Service versions (only for open ports, max 30)
    svc_lines: List[str] = []
    for (proto, port), info in sorted(report.service_map.items()):
        if info.get("product") or info.get("version"):
            product = info.get("product") or ""
            version = info.get("version") or ""
            svc_name = info.get("service_name") or ""
            svc_lines.append(
                f"    {proto}/{port} {svc_name}: {product} {version}".rstrip()
            )
    if svc_lines:
        lines.append(f"  Service versions ({len(svc_lines)}):")
        lines.extend(svc_lines[:30])
        if len(svc_lines) > 30:
            lines.append(f"    … and {len(svc_lines) - 30} more")

    # Merged
    lines.append(
        f"  Merged open ports ({len(report.merged_tcp_open)}): "
        f"{_port_list_str(report.merged_tcp_open)}"
    )

    return lines


def _port_list_str(ports: List[int], max_show: int = 30) -> str:
    """Format a port list as a short string."""
    if len(ports) <= max_show:
        return ", ".join(str(p) for p in ports)
    shown = ", ".join(str(p) for p in ports[:max_show])
    return f"{shown} … (+{len(ports) - max_show} more)"
