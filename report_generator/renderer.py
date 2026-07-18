"""HTML and PDF report renderers.

This module provides:

* :class:`HtmlRenderer` — takes a :class:`ReportData` from the collector and
  produces a standalone HTML string using a Jinja2 template.
* :class:`PdfRenderer` — wraps *HtmlRenderer* and converts the HTML to PDF
  via **WeasyPrint**, with intelligent page-break handling.

Usage::

    from report_generator.renderer import HtmlRenderer, PdfRenderer

    html = HtmlRenderer().render(report_data)
    PdfRenderer().render_to_file(report_data, "output.pdf")
"""

from __future__ import annotations

import logging
import os
import sys
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from jinja2 import Environment, FileSystemLoader, select_autoescape

# Allow importing from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from report_generator.collector import ReportData, ReportFinding, ReportSummary, HostSummary  # noqa: E402

logger = logging.getLogger(__name__)


# ── Helper dataclass for template ─────────────────────────────────────────────

@dataclass
class AlgoDetail:
    """Unique algorithm info shown once in the Algorithm Reference section."""
    canonical_name: str
    severity: str
    kb_type: Optional[str]
    kb_attack: Optional[str]
    oid: Optional[str]
    advice: Optional[str]
    in_kb: bool
    host_count: int

# ── Paths ─────────────────────────────────────────────────────────────────────

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_DEFAULT_TEMPLATE = "report.html"


# ── HTML Renderer ─────────────────────────────────────────────────────────────

class HtmlRenderer:
    """Render a :class:`ReportData` into a standalone HTML string.

    Parameters
    ----------
    template_dir : str | Path | None
        Directory containing Jinja2 templates.  Defaults to the built-in
        ``report_generator/templates/`` directory.
    template_name : str
        Name of the template file inside *template_dir*.
    """

    def __init__(
        self,
        *,
        template_dir: Optional[str] = None,
        template_name: str = _DEFAULT_TEMPLATE,
    ) -> None:
        tdir = Path(template_dir) if template_dir else _TEMPLATE_DIR
        self._env = Environment(
            loader=FileSystemLoader(str(tdir)),
            autoescape=select_autoescape(["html"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._template_name = template_name

    def render(
        self,
        data: ReportData,
        *,
        device_type: str = "server",
        extra_context: Optional[Dict[str, Any]] = None,
        filter_ips: Optional[List[str]] = None,
        filter_ports: Optional[List[str]] = None,
        filter_services: Optional[List[str]] = None,
        filter_severities: Optional[List[str]] = None,
    ) -> str:
        """Return the rendered HTML string for the given *data*.

        Parameters
        ----------
        data : ReportData
            The collected + summarised report payload from
            :meth:`ReportCollector.collect`.
        device_type : str
            Label shown on the cover page (``"server"`` by default).
        extra_context : dict | None
            Additional key/value pairs injected into the template context.
        filter_ips : list[str] | None
            If given, only include findings for these IP addresses.
        filter_ports : list[str] | None
            If given, only include findings on these ports.
        filter_services : list[str] | None
            If given, only include findings for these service types (lowercase).
        filter_severities : list[str] | None
            If given, only include findings with these severity levels.
        """
        template = self._env.get_template(self._template_name)

        # ── Apply filters (for CLI / server-side PDF generation) ──────────
        findings = _filter_findings(
            data.findings,
            filter_ips=filter_ips,
            filter_ports=filter_ports,
            filter_services=filter_services,
            filter_severities=filter_severities,
        )

        # Recompute summary from the (possibly filtered) finding list
        summary = _recompute_summary(findings, data.summary) if (
            filter_ips or filter_ports or filter_services or filter_severities
        ) else data.summary

        # Sort service breakdown by count descending for the template
        service_sorted: List[Tuple[str, int]] = sorted(
            summary.service_breakdown.items(),
            key=lambda kv: (-kv[1], kv[0]),
        )

        # Group findings by host IP (preserving per-host sort order)
        findings_by_host = _group_by_host(findings)

        # Group findings by severity (Critical → High → Medium → Low → Info)
        findings_by_severity = _group_by_severity(findings)

        # Build unique algorithm details (one entry per canonical_name)
        algo_details = _build_algo_details(findings)

        # Build per-host service summary strings for host headers
        host_services = _build_host_services(findings)

        # Build per-host summary map for quick lookup
        host_summaries_map = _build_host_summaries_map(summary.hosts)

        # Build OS guesses map for host headers
        os_guesses_map = {h.ip_address: h.os_guess for h in summary.hosts if h.os_guess}

        # Build service list string for cover (use resolved service names).
        # Extract unique *base* service names for a clean, compact list.
        # e.g. "SMTPS (Implicit TLS)" → "SMTPS", "HTTP Proxy / Alt" → "HTTP"
        svc_names_seen: List[str] = []
        svc_names_set: set = set()
        for f in findings:
            name = f.service_name or f.service_type or ""
            # Extract short base name for the cover page
            base = name.split("(")[0].split("/")[0].strip()
            if not base:
                base = name
            if base and base not in svc_names_set:
                svc_names_set.add(base)
                svc_names_seen.append(base)
        service_list = " · ".join(svc_names_seen) if svc_names_seen else "—"

        ctx: Dict[str, Any] = {
            "scan_id": data.scan_id,
            "run_id": data.run_id,
            "generated_at": datetime.now(timezone.utc).strftime(
                "%Y-%m-%d %H:%M UTC"
            ),
            "device_type": device_type.title(),
            "summary": summary,
            "findings": findings,
            "findings_by_host": findings_by_host,
            "findings_by_severity": findings_by_severity,
            "algo_details": algo_details,
            "service_breakdown_sorted": service_sorted,
            "host_services": host_services,
            "host_summaries_map": host_summaries_map,
            "os_guesses_map": os_guesses_map,
            "service_list": service_list,
            "pdf_mode": False,
        }
        if extra_context:
            ctx.update(extra_context)

        return template.render(**ctx)

    def render_to_file(
        self,
        data: ReportData,
        output_path: str,
        **kwargs: Any,
    ) -> str:
        """Render and write the HTML to *output_path*.  Returns the path."""
        html = self.render(data, **kwargs)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(html, encoding="utf-8")
        logger.info("HTML report written → %s", output_path)
        return output_path


# ── PDF Renderer ──────────────────────────────────────────────────────────────

class PdfRenderer:
    """Render a :class:`ReportData` into a PDF via WeasyPrint.

    The HTML is first produced by :class:`HtmlRenderer`, then converted to
    PDF.  The template already includes ``page-break-inside: avoid`` and
    ``page-break-after: always`` rules so findings and host cards are never
    split across pages.

    Parameters
    ----------
    html_renderer : HtmlRenderer | None
        Pre-configured HTML renderer.  A default one is created if *None*.
    """

    def __init__(
        self,
        *,
        html_renderer: Optional[HtmlRenderer] = None,
    ) -> None:
        self._html = html_renderer or HtmlRenderer()

    def render(
        self,
        data: ReportData,
        **kwargs: Any,
    ) -> bytes:
        """Return the PDF content as *bytes*.

        All *kwargs* are forwarded to :meth:`HtmlRenderer.render`.
        """
        from weasyprint import HTML  # lazy import — heavy dependency

        kwargs.setdefault("extra_context", {})["pdf_mode"] = True
        html_str = self._html.render(data, **kwargs)
        pdf_bytes: bytes = HTML(
            string=html_str,
            base_url=str(_TEMPLATE_DIR),
        ).write_pdf()
        return pdf_bytes

    def render_to_file(
        self,
        data: ReportData,
        output_path: str,
        **kwargs: Any,
    ) -> str:
        """Render and write the PDF to *output_path*.  Returns the path."""
        pdf_bytes = self.render(data, **kwargs)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_bytes(pdf_bytes)
        logger.info("PDF report written → %s (%d bytes)", output_path, len(pdf_bytes))
        return output_path


# ── Template helpers ──────────────────────────────────────────────────────────

def _group_by_host(
    findings: List[ReportFinding],
) -> List[Tuple[str, List[ReportFinding]]]:
    """Group findings by IP address, preserving the sort order within each host.

    Returns a list of ``(ip_address, [findings…])`` tuples sorted by the
    first finding's position (i.e. highest severity first among hosts).
    """
    groups: OrderedDict[str, List[ReportFinding]] = OrderedDict()
    for f in findings:
        groups.setdefault(f.ip_address, []).append(f)
    return list(groups.items())


def _build_algo_details(
    findings: List[ReportFinding],
) -> List[AlgoDetail]:
    """Build a deduplicated list of algorithm details for the reference section.

    One :class:`AlgoDetail` per unique ``canonical_name``, sorted by severity
    (critical first) then alphabetically.
    """
    seen: Dict[str, AlgoDetail] = {}
    host_sets: Dict[str, set] = {}

    for f in findings:
        name = f.canonical_name
        if name not in seen:
            seen[name] = AlgoDetail(
                canonical_name=name,
                severity=f.severity,
                kb_type=f.kb_type,
                kb_attack=f.kb_attack,
                oid=f.oid,
                advice=f.advice,
                in_kb=f.in_kb,
                host_count=0,
            )
            host_sets[name] = set()
        host_sets[name].add(f.ip_address)

    # Set host counts
    for name, detail in seen.items():
        detail.host_count = len(host_sets[name])

    # Severity order for sorting
    _sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    result = list(seen.values())
    result.sort(key=lambda a: (_sev_order.get(a.severity, 5), a.canonical_name))
    return result


def _group_by_severity(
    findings: List[ReportFinding],
) -> List[Tuple[str, List[ReportFinding]]]:
    """Group findings by severity level.

    Returns a list of ``(severity_label, [findings…])`` tuples in order:
    Critical → High → Medium → Low → Informational.  Only severity levels
    that have at least one finding are included.
    """
    _sev_order = ["Critical", "High", "Medium", "Low", "Informational"]
    groups: Dict[str, List[ReportFinding]] = {}
    for f in findings:
        groups.setdefault(f.severity, []).append(f)
    return [(sev, groups[sev]) for sev in _sev_order if sev in groups]


def _build_host_services(
    findings: List[ReportFinding],
) -> Dict[str, str]:
    """Build a per-host service summary string.

    For each host IP, returns a string like ``"SSH · HTTPS · SMTPS"``
    listing unique resolved service names found in the findings.
    """
    host_data: Dict[str, Tuple[set, set]] = {}  # ip → (service_names, ports)
    for f in findings:
        if f.ip_address not in host_data:
            host_data[f.ip_address] = (set(), set())
        svc_names, ports = host_data[f.ip_address]
        # Prefer resolved service_name, fallback to service_type
        name = f.service_name or f.service_type
        svc_names.add(name)
        if f.port is not None:
            port_str = f"{f.port}/{f.protocol}" if f.protocol else str(f.port)
            ports.add(port_str)

    result: Dict[str, str] = {}
    for ip, (svc_names, ports) in host_data.items():
        parts = sorted(svc_names) + sorted(ports)
        result[ip] = " · ".join(parts)
    return result


def _build_host_summaries_map(
    hosts: List,
) -> Dict[str, Any]:
    """Build a dict mapping IP → HostSummary for quick template lookup."""
    return {h.ip_address: h for h in hosts}


# ── Filtering helpers ─────────────────────────────────────────────────────────

def _filter_findings(
    findings: List[ReportFinding],
    *,
    filter_ips: Optional[List[str]] = None,
    filter_ports: Optional[List[str]] = None,
    filter_services: Optional[List[str]] = None,
    filter_severities: Optional[List[str]] = None,
) -> List[ReportFinding]:
    """Return findings that match all supplied filter criteria.

    Each filter is an *allowlist*.  If a filter is ``None`` or empty, it is
    not applied (i.e. all values pass).  When multiple filters are given
    they are combined with AND logic.
    """
    # Fast path — nothing to filter
    if not any([filter_ips, filter_ports, filter_services, filter_severities]):
        return findings

    ip_set = set(filter_ips) if filter_ips else None
    port_set = set(filter_ports) if filter_ports else None
    svc_set = set(s.lower() for s in filter_services) if filter_services else None
    sev_set = set(s.lower() for s in filter_severities) if filter_severities else None

    result: List[ReportFinding] = []
    for f in findings:
        if ip_set and f.ip_address not in ip_set:
            continue
        if port_set and str(f.port or "") not in port_set:
            continue
        if svc_set and (f.service_type or "").lower() not in svc_set:
            continue
        if sev_set and f.severity.lower() not in sev_set:
            continue
        result.append(f)
    return result


def _recompute_summary(
    findings: List[ReportFinding],
    original_summary: "ReportSummary",
) -> "ReportSummary":
    """Build a new :class:`ReportSummary` from a (filtered) finding list.

    Preserves the same dataclass shape as the collector's output, but with
    counts re-computed from the supplied *findings*.
    """
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    host_counts: Dict[str, Dict[str, int]] = {}
    service_breakdown: Dict[str, int] = {}
    algo_counter: Dict[str, int] = {}

    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        # per-host
        hc = host_counts.setdefault(
            f.ip_address,
            {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0, "total": 0},
        )
        hc["total"] += 1
        hc[f.severity.lower()] = hc.get(f.severity.lower(), 0) + 1
        # service
        svc = f.service_type or "unknown"
        service_breakdown[svc] = service_breakdown.get(svc, 0) + 1
        # algo
        algo_counter[f.canonical_name] = algo_counter.get(f.canonical_name, 0) + 1

    hosts = [
        HostSummary(
            ip_address=ip,
            total=c["total"],
            critical=c["critical"],
            high=c["high"],
            medium=c["medium"],
            low=c["low"],
            informational=c["informational"],
        )
        for ip, c in host_counts.items()
    ]

    from report_generator.collector import AlgorithmCount
    top_algos = sorted(
        [AlgorithmCount(canonical_name=n, count=c, severity="", severity_raw=None) for n, c in algo_counter.items()],
        key=lambda a: (-a.count, a.canonical_name),
    )[:10]

    return ReportSummary(
        total_findings=len(findings),
        total_occurrences=sum(f.occurrences for f in findings),
        critical_count=sev_counts["Critical"],
        high_count=sev_counts["High"],
        medium_count=sev_counts["Medium"],
        low_count=sev_counts["Low"],
        informational_count=sev_counts["Informational"],
        hosts=hosts,
        top_algorithms=top_algos,
        service_breakdown=service_breakdown,
    )
