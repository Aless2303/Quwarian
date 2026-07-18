"""Report data collector: steps 1–3 of the Report Generator Module.

This module handles:
  1. **Data Collection** — fetches findings from the DB (with port info via
     JOIN), enriches each finding with KB data (OID, advice).
  2. **Finding ID & Sorting** — assigns sequential IDs (CPT-001, CPT-002 …)
     and sorts by severity descending, then IP, then port.
  3. **Statistics & Summary** — counts per severity, per host, per algorithm,
     per service type.

Usage::

    from report_generator.collector import ReportCollector

    collector = ReportCollector(db=db, kb_path="knowledge_base_0.json")
    report_data = collector.collect(scan_id="...")
    # report_data.findings  — sorted list of ReportFinding
    # report_data.summary   — ReportSummary with severity/host/algo/service stats
"""

from __future__ import annotations

import os
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# Allow importing from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from discovery_module.db import Database  # noqa: E402
from crypto_analysis.kb_lookup import (  # noqa: E402
    KBEntry,
    KnowledgeBase,
    SEVERITY_ORDER,
)
from report_generator.enrichment import enrich_finding  # noqa: E402


# ── Severity mapping (DB → English for report) ──────────────────────────────

_SEVERITY_LABEL: Dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}


def severity_label(status: Optional[str]) -> str:
    """Convert a KB status string to an English severity label.

    Unknown or *None* values are mapped to ``"Informational"``.
    """
    if status is None:
        return "Informational"
    return _SEVERITY_LABEL.get(status, "Informational")


def _severity_sort_key(status: Optional[str]) -> int:
    """Return a sort key so that *critical* comes first (highest number)."""
    if status is None:
        return -1
    return SEVERITY_ORDER.get(status, -1)


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ReportFinding:
    """One entry in the final report findings table.

    Contains all the information needed to render a single row in the
    pentest-style report.  Duplicate findings (same algorithm on the same
    host:port:service — e.g. from TLS cipher enumeration) are collapsed
    into a single entry; *occurrences* records how many raw DB rows
    were merged.
    """
    finding_id: str              # e.g. "CPT-001"
    canonical_name: str          # algorithm name (e.g. "DH-1024")
    severity: str                # English: Critical / High / Medium / Low / Informational
    severity_raw: Optional[str]  # DB value: critical / high / medium / low / None
    ip_address: str
    port: Optional[int]
    protocol: Optional[str]      # tcp / udp / None
    service_type: str            # ssh / tls / starttls / vpn / certificate / ...
    kb_type: Optional[str]       # algorithm category (symmetric / asymmetric / hash / ...)
    kb_attack: Optional[str]     # attack description
    oid: Optional[str]           # OID from KB
    advice: Optional[str]        # recommendation text (for the chosen device type)
    in_kb: bool
    occurrences: int = 1         # how many raw findings were collapsed into this one
    # ── Enrichment fields (Phase 2: report quality overhaul) ──────────────
    service_name: Optional[str] = None           # "SMTPS", "DoT", "SSH", "LDAPS" …
    algorithm_role: Optional[str] = None         # "Hash in X.509 certificate signature (DoT · 853/tcp)"
    contextual_advice: Optional[str] = None      # service-specific recommendation
    cert_subject: Optional[str] = None           # "CN=mail.example.com"
    cert_issuer: Optional[str] = None            # "CN=Let's Encrypt Authority X3"
    cert_not_after: Optional[str] = None         # "2025-08-15"
    cert_days_to_expiry: Optional[int] = None    # 23
    cert_is_expired: Optional[bool] = None
    cert_is_self_signed: Optional[bool] = None
    cert_expiry_warning: Optional[str] = None    # "⚠ Expires in 23 days"
    cert_summary: Optional[str] = None           # combined cert info string
    # ── Credentialed host-inspection fields (optional, None without inspection) ──
    host_runtime: Optional[str] = None           # detected crypto runtime (openssl/openssh/jdk)
    host_runtime_version: Optional[str] = None   # detected runtime version (e.g. "1.0.2k")
    host_exposure: Optional[str] = None          # network / localhost / unknown
    host_process: Optional[str] = None           # listening process name (e.g. "nginx")
    remediation_status: Optional[str] = None     # validated / prerequisite / unknown
    remediation_note: Optional[str] = None       # sequenced remediation text
    is_manual: bool = False                      # analyst-entered (manual) finding/CPT
    is_overridden: bool = False                  # automatic finding edited by an analyst override


@dataclass
class HostSummary:
    """Per-host aggregated counts."""
    ip_address: str
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    os_guess: Optional[str] = None   # nmap OS identification


@dataclass
class AlgorithmCount:
    """Algorithm name with its occurrence count and severity."""
    canonical_name: str
    count: int
    severity: str              # English label
    severity_raw: Optional[str]


@dataclass
class ReportSummary:
    """Aggregated statistics for the report summary page."""
    total_findings: int = 0
    total_occurrences: int = 0  # sum of all finding occurrences (before dedup)
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    informational_count: int = 0
    hosts: List[HostSummary] = field(default_factory=list)
    top_algorithms: List[AlgorithmCount] = field(default_factory=list)
    service_breakdown: Dict[str, int] = field(default_factory=dict)
    expired_certs: int = 0           # count of expired certificates
    expiring_soon_certs: int = 0     # certs expiring within 30 days
    self_signed_certs: int = 0       # self-signed certificate count


@dataclass
class ReportData:
    """Complete data package ready for rendering."""
    scan_id: str
    run_id: str
    findings: List[ReportFinding] = field(default_factory=list)
    summary: ReportSummary = field(default_factory=ReportSummary)


# ── Collector ─────────────────────────────────────────────────────────────────

class ReportCollector:
    """Collects, enriches, sorts, and summarizes crypto findings for a report.

    Parameters
    ----------
    db : Database
        The discovery / crypto analysis database.
    kb_path : str | None
        Path to ``knowledge_base_0.json``.
    kb : KnowledgeBase | None
        Pre-loaded KB instance (takes priority over *kb_path*).
    device_type : str
        Default device type for advice lookup (``"server"`` by default).
    """

    def __init__(
        self,
        db: Database,
        *,
        kb_path: Optional[str] = None,
        kb: Optional[KnowledgeBase] = None,
        device_type: str = "server",
    ) -> None:
        self.db = db
        self.device_type = device_type
        if kb is not None:
            self.kb = kb
        else:
            if kb_path is None:
                kb_path = os.path.join(
                    os.path.dirname(__file__), "..", "knowledge_base_0.json"
                )
            self.kb = KnowledgeBase.from_file(kb_path)

    # ── Public API ────────────────────────────────────────────────────────

    def collect(self, scan_id: str) -> ReportData:
        """Run the full collection pipeline for a scan.

        1. Resolve the latest crypto analysis run for the given *scan_id*.
        2. Fetch all findings (with port info via JOIN).
        3. Fetch supplementary data (nmap services, cert details, OS guesses).
        4. Enrich each finding with KB data + contextual enrichment (OID,
           advice, service name, algorithm role, cert context).
        5. Sort by severity desc → IP → port.
        6. Assign sequential finding IDs (CPT-001, CPT-002 …).
        7. Compute summary statistics.

        Returns a :class:`ReportData` ready for rendering.
        """
        # Step 1: resolve run_id from scan_id (may be absent if only manual
        # findings exist or crypto analysis was not run).
        runs = self.db.list_crypto_analysis_runs(scan_id)
        run_id = runs[0]["id"] if runs else ""

        # Step 2: fetch findings with port info
        raw_findings = self.db.list_crypto_findings_for_report(run_id) if run_id else []

        # Step 3: fetch supplementary data for enrichment
        nmap_services = self._load_nmap_services(scan_id)
        cert_details = self._load_cert_details(scan_id)
        os_guesses = self._load_os_guesses(scan_id)
        host_inspection = self._load_host_inspection(scan_id)
        overrides = self._load_overrides(scan_id)
        manual_findings = self._load_manual_findings(
            scan_id, nmap_services=nmap_services,
            cert_details=cert_details, host_inspection=host_inspection,
        )

        if not raw_findings and not manual_findings:
            return ReportData(scan_id=scan_id, run_id=run_id)

        # Steps 4-6: enrich, sort, assign IDs
        findings = self._enrich_sort_and_assign(
            raw_findings,
            nmap_services=nmap_services,
            cert_details=cert_details,
            host_inspection=host_inspection,
            manual_findings=manual_findings,
            overrides=overrides,
        )

        # Step 7: compute summary
        summary = self._compute_summary(findings, os_guesses=os_guesses)

        return ReportData(
            scan_id=scan_id,
            run_id=run_id,
            findings=findings,
            summary=summary,
        )

    def collect_by_run_id(self, scan_id: str, run_id: str) -> ReportData:
        """Collect using an explicit *run_id* (skip resolution)."""
        raw_findings = self.db.list_crypto_findings_for_report(run_id)

        # Fetch supplementary data for enrichment
        nmap_services = self._load_nmap_services(scan_id)
        cert_details = self._load_cert_details(scan_id)
        os_guesses = self._load_os_guesses(scan_id)
        host_inspection = self._load_host_inspection(scan_id)
        overrides = self._load_overrides(scan_id)
        manual_findings = self._load_manual_findings(
            scan_id, nmap_services=nmap_services,
            cert_details=cert_details, host_inspection=host_inspection,
        )

        findings = self._enrich_sort_and_assign(
            raw_findings,
            nmap_services=nmap_services,
            cert_details=cert_details,
            host_inspection=host_inspection,
            manual_findings=manual_findings,
            overrides=overrides,
        )
        summary = self._compute_summary(findings, os_guesses=os_guesses)
        return ReportData(
            scan_id=scan_id,
            run_id=run_id,
            findings=findings,
            summary=summary,
        )

    # ── Internal: load supplementary data for enrichment ──────────────────

    def _load_nmap_services(
        self, scan_id: str
    ) -> Optional[Dict[tuple, Dict[str, str]]]:
        """Load nmap service data indexed by (ip, port, protocol)."""
        try:
            raw = self.db.list_nmap_services_for_scan(scan_id)
        except Exception:
            return None
        if not raw:
            return None
        result: Dict[tuple, Dict[str, str]] = {}
        for row in raw:
            key = (
                row["ip_address"],
                row["port"],
                (row.get("protocol") or "tcp").lower(),
            )
            result[key] = {
                "service_name": row.get("service_name"),
                "service_product": row.get("service_product"),
                "service_tunnel": row.get("service_tunnel"),
            }
        return result

    def _load_cert_details(
        self, scan_id: str
    ) -> Optional[Dict[tuple, Dict[str, Any]]]:
        """Load certificate details indexed by (ip, port)."""
        try:
            raw = self.db.list_certificate_details_for_report(scan_id)
        except Exception:
            return None
        if not raw:
            return None
        result: Dict[tuple, Dict[str, Any]] = {}
        for row in raw:
            key = (row["ip_address"], row.get("port"))
            # Keep the first cert found per (ip, port) — dedup
            if key not in result:
                result[key] = row
        return result

    def _load_os_guesses(
        self, scan_id: str
    ) -> Optional[Dict[str, str]]:
        """Load OS guesses indexed by IP address."""
        try:
            raw = self.db.list_os_guesses_for_scan(scan_id)
        except Exception:
            return None
        if not raw:
            return None
        return {row["ip_address"]: row["os_guess"] for row in raw}

    def _load_host_inspection(
        self, scan_id: str
    ) -> Optional[Dict[tuple, Dict[str, Any]]]:
        """Load credentialed host-inspection services indexed by (ip, protocol, port).

        Returns ``None`` when no credentialed inspection was run for the scan, so
        the normal (unauthenticated) report is unaffected.
        """
        try:
            raw = self.db.list_host_inspection_services(scan_id)
        except Exception:
            return None
        if not raw:
            return None
        result: Dict[tuple, Dict[str, Any]] = {}
        for row in raw:
            key = (row["ip_address"], (row.get("protocol") or "tcp").lower(), row.get("port"))
            result[key] = row
        return result

    def _load_overrides(self, scan_id: str) -> Dict[tuple, Dict[str, Any]]:
        """Load analyst overrides for automatic findings, keyed by identity.

        Key is ``(ip_address, port, canonical_name)``. Returns an empty dict when
        none exist, so unedited reports are unaffected.
        """
        try:
            rows = self.db.list_finding_overrides(scan_id)
        except Exception:
            return {}
        out: Dict[tuple, Dict[str, Any]] = {}
        for row in rows or []:
            out[(row.get("ip_address") or "", row.get("port"), row.get("canonical_name") or "")] = row
        return out

    def _load_manual_findings(
        self,
        scan_id: str,
        *,
        nmap_services: Optional[Dict[tuple, Dict[str, str]]] = None,
        cert_details: Optional[Dict[tuple, Dict[str, Any]]] = None,
        host_inspection: Optional[Dict[tuple, Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Build enriched finding dicts for analyst-entered (manual) findings.

        If the analyst supplied a recommendation (a full CPT), the entry is used
        AS-IS with no enrichment. Otherwise the missing fields are auto-enriched
        from the KB (when the algorithm is catalogued) plus contextual
        enrichment. Unknown algorithms are kept gracefully (``in_kb=False``,
        empty KB fields) so the entry still renders.
        """
        try:
            rows = self.db.list_manual_findings(scan_id)
        except Exception:
            return []
        if not rows:
            return []

        out: List[Dict[str, Any]] = []
        for row in rows:
            canonical = (row.get("canonical_name") or "(unspecified)").strip()
            user_reco = (row.get("recommendation") or "").strip()
            entry = self.kb.lookup(canonical)
            in_kb = entry is not None

            severity_raw = row.get("severity") or (entry.status if entry else None)
            kb_attack = row.get("attack_vector") or (entry.attack if entry else None)
            oid = row.get("oid") or (entry.oid if entry else None)
            kb_advice = None
            if entry:
                adv = (
                    entry.advice.get(self.device_type)
                    or entry.advice.get("general")
                    or entry.advice.get("server")
                )
                kb_advice = adv.recommendation if adv else None

            data: Dict[str, Any] = {
                "canonical_name": canonical,
                "severity": severity_label(severity_raw),
                "severity_raw": severity_raw,
                "ip_address": row.get("ip_address") or "",
                "port": row.get("port"),
                "protocol": row.get("protocol"),
                "service_type": row.get("service_type") or "",
                "kb_type": entry.type if entry else None,
                "kb_attack": kb_attack,
                "oid": oid,
                "advice": kb_advice,
                "in_kb": in_kb,
                "is_manual": True,
            }

            if user_reco:
                # Full CPT supplied by the analyst → use as-is, NO enrichment.
                data["service_name"] = row.get("service_type") or None
                data["algorithm_role"] = row.get("algorithm_role")
                data["contextual_advice"] = user_reco
                for k in (
                    "cert_subject", "cert_issuer", "cert_not_after", "cert_days_to_expiry",
                    "cert_is_expired", "cert_is_self_signed", "cert_expiry_warning",
                    "cert_summary", "host_runtime", "host_runtime_version",
                    "host_exposure", "host_process", "remediation_status", "remediation_note",
                ):
                    data.setdefault(k, None)
            else:
                # Auto-enrich the missing pieces (service name, role, advice,
                # cert + host-inspection context).
                enrich_finding(
                    data,
                    nmap_services=nmap_services,
                    cert_details=cert_details,
                    host_inspection=host_inspection,
                )
                if row.get("algorithm_role"):
                    data["algorithm_role"] = row["algorithm_role"]

            out.append(data)
        return out

    # ── Internal: enrich, sort, assign IDs ────────────────────────────────

    def _enrich_sort_and_assign(
        self,
        raw_findings: List[Dict[str, Any]],
        *,
        nmap_services: Optional[Dict[tuple, Dict[str, str]]] = None,
        cert_details: Optional[Dict[tuple, Dict[str, Any]]] = None,
        host_inspection: Optional[Dict[tuple, Dict[str, Any]]] = None,
        manual_findings: Optional[List[Dict[str, Any]]] = None,
        overrides: Optional[Dict[tuple, Dict[str, Any]]] = None,
    ) -> List[ReportFinding]:
        """Enrich raw DB rows with KB data, deduplicate, sort, and assign IDs.

        **Deduplication**: TLS cipher enumeration can produce the same
        algorithm multiple times for the same host:port:service (once per
        cipher suite that uses it).  We collapse those into a single
        finding and record the count in *occurrences*.

        Dedup key: ``(canonical_name, ip_address, port, protocol, service_type)``
        """
        # ── Phase 1: enrich each row with KB data ─────────────────────────
        # Use an ordered dict keyed by dedup key to collapse duplicates
        # while preserving first-seen order.
        # Dedup key: (canonical_name, ip, port, protocol, service_type)
        dedup: Dict[tuple, Dict[str, Any]] = {}
        dedup_count: Counter = Counter()

        for row in raw_findings:
            canonical = row["canonical_name"]
            ip = row["ip_address"]
            port = row.get("port")
            protocol = row.get("protocol")
            service = row["service_type"]

            key = (canonical, ip, port, protocol, service)
            dedup_count[key] += 1

            if key in dedup:
                continue  # already enriched — just count

            entry: Optional[KBEntry] = self.kb.lookup(canonical)

            # OID from KB
            oid = entry.oid if entry else None

            # Advice: try specific device_type, fallback to "general", then "server"
            advice_text: Optional[str] = None
            if entry:
                adv = entry.advice.get(self.device_type)
                if not adv:
                    adv = entry.advice.get("general")
                if not adv:
                    adv = entry.advice.get("server")
                if adv:
                    advice_text = adv.recommendation

            severity_raw = row.get("kb_status")
            data: Dict[str, Any] = {
                "canonical_name": canonical,
                "severity": severity_label(severity_raw),
                "severity_raw": severity_raw,
                "ip_address": ip,
                "port": port,
                "protocol": protocol,
                "service_type": service,
                "kb_type": row.get("kb_type"),
                "kb_attack": row.get("kb_attack"),
                "oid": oid,
                "advice": advice_text,
                "in_kb": row.get("in_kb", False),
            }

            # ── Contextual enrichment (service name, role, advice, certs) ─
            enrich_finding(
                data,
                nmap_services=nmap_services,
                cert_details=cert_details,
                host_inspection=host_inspection,
            )

            # ── Analyst override (edits displayed severity / text) ────────
            ov = None
            if overrides:
                ov = (
                    overrides.get((ip or "", port, canonical))
                    or overrides.get((ip or "", str(port) if port is not None else None, canonical))
                )
            if ov:
                if ov.get("severity"):
                    data["severity_raw"] = ov["severity"]
                    data["severity"] = severity_label(ov["severity"])
                if ov.get("attack_vector"):
                    data["kb_attack"] = ov["attack_vector"]
                if ov.get("recommendation"):
                    data["contextual_advice"] = ov["recommendation"]
                if ov.get("algorithm_role"):
                    data["algorithm_role"] = ov["algorithm_role"]
                data["is_overridden"] = True

            dedup[key] = data

        # ── Phase 2: build sortable list ──────────────────────────────────
        enriched: List[Tuple[Optional[str], str, Optional[int], int, Dict[str, Any]]] = []
        for key, data in dedup.items():
            enriched.append(
                (
                    data["severity_raw"],
                    data["ip_address"],
                    data["port"],
                    dedup_count[key],
                    data,
                )
            )

        # Merge analyst-entered (manual) findings — already enriched (or used
        # as-is when the analyst provided a full CPT). They sort and receive
        # CPT IDs alongside the automatic findings.
        for data in (manual_findings or []):
            enriched.append(
                (data.get("severity_raw"), data.get("ip_address", ""), data.get("port"), 1, data)
            )

        # Sort: severity descending (critical first), then IP ascending, then port ascending
        enriched.sort(
            key=lambda t: (
                -_severity_sort_key(t[0]),  # severity desc
                _ip_sort_key(t[1]),         # IP ascending
                t[2] if t[2] is not None else 0,  # port ascending
            )
        )

        # ── Phase 3: assign finding IDs ───────────────────────────────────
        findings: List[ReportFinding] = []
        for idx, (_, _, _, occ, data) in enumerate(enriched, start=1):
            findings.append(
                ReportFinding(
                    finding_id=f"CPT-{idx:03d}",
                    occurrences=occ,
                    **data,
                )
            )
        return findings

    # ── Internal: compute summary statistics ──────────────────────────────

    def _compute_summary(
        self,
        findings: List[ReportFinding],
        *,
        os_guesses: Optional[Dict[str, str]] = None,
    ) -> ReportSummary:
        """Build aggregated stats from sorted findings."""
        sev_counter: Counter = Counter()
        host_map: Dict[str, Counter] = defaultdict(Counter)
        algo_counter: Counter = Counter()
        algo_severity: Dict[str, Optional[str]] = {}
        service_counter: Counter = Counter()
        expired_certs = 0
        expiring_soon_certs = 0
        self_signed_certs = 0
        cert_seen: set = set()  # dedup cert stats by (ip, port)

        for f in findings:
            sev_counter[f.severity] += 1
            host_map[f.ip_address][f.severity] += 1
            algo_counter[f.canonical_name] += 1
            if f.canonical_name not in algo_severity:
                algo_severity[f.canonical_name] = f.severity_raw
            service_counter[f.service_type] += 1

            # Certificate stats (deduplicated by ip+port)
            if f.service_type == "certificate" and f.cert_is_expired is not None:
                cert_key = (f.ip_address, f.port)
                if cert_key not in cert_seen:
                    cert_seen.add(cert_key)
                    if f.cert_is_expired:
                        expired_certs += 1
                    elif f.cert_days_to_expiry is not None and f.cert_days_to_expiry <= 30:
                        expiring_soon_certs += 1
                    if f.cert_is_self_signed:
                        self_signed_certs += 1

        # Host summaries sorted by total findings descending
        hosts: List[HostSummary] = []
        for ip, counts in host_map.items():
            os_guess = os_guesses.get(ip) if os_guesses else None
            hosts.append(
                HostSummary(
                    ip_address=ip,
                    total=sum(counts.values()),
                    critical=counts.get("Critical", 0),
                    high=counts.get("High", 0),
                    medium=counts.get("Medium", 0),
                    low=counts.get("Low", 0),
                    informational=counts.get("Informational", 0),
                    os_guess=os_guess,
                )
            )
        hosts.sort(key=lambda h: (-h.total, h.ip_address))

        # Top algorithms by count (up to 10)
        top_algos: List[AlgorithmCount] = []
        for name, count in algo_counter.most_common(10):
            raw = algo_severity.get(name)
            top_algos.append(
                AlgorithmCount(
                    canonical_name=name,
                    count=count,
                    severity=severity_label(raw),
                    severity_raw=raw,
                )
            )

        return ReportSummary(
            total_findings=len(findings),
            total_occurrences=sum(f.occurrences for f in findings),
            critical_count=sev_counter.get("Critical", 0),
            high_count=sev_counter.get("High", 0),
            medium_count=sev_counter.get("Medium", 0),
            low_count=sev_counter.get("Low", 0),
            informational_count=sev_counter.get("Informational", 0),
            hosts=hosts,
            top_algorithms=top_algos,
            service_breakdown=dict(service_counter),
            expired_certs=expired_certs,
            expiring_soon_certs=expiring_soon_certs,
            self_signed_certs=self_signed_certs,
        )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _ip_sort_key(ip: str) -> Tuple[int, ...]:
    """Convert an IPv4 string to a tuple of ints for correct numeric sorting.

    ``"10.0.10.252"`` → ``(10, 0, 10, 252)`` so that ``10.0.10.2`` sorts
    before ``10.0.10.19``.  Non-IPv4 strings sort after all valid IPs.
    """
    try:
        return tuple(int(octet) for octet in ip.split("."))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)
