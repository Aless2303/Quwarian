"""Crypto Analyzer: the main pipeline tying extraction → normalization → KB lookup.

For a given scan, the analyzer:
  1. Extracts raw crypto data from all analysis tables (via :mod:`extractor`).
  2. Normalizes every raw algorithm string to canonical KB names (via :mod:`normalizer`).
  3. Looks up each canonical name in the knowledge base (via :mod:`kb_lookup`).
  4. Produces a list of :class:`AlgorithmFinding` objects per host/port/service.
  5. Optionally persists the findings to two new DB tables.

Usage::

    from crypto_analysis.analyzer import CryptoAnalyzer

    analyzer = CryptoAnalyzer(db=db, kb_path="knowledge_base_0.json")
    run = analyzer.analyze(scan_id="...")
    analyzer.save(run)           # persist to DB
"""

from __future__ import annotations

import sys
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Allow importing discovery_module when running from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from discovery_module.db import Database  # noqa: E402

from crypto_analysis.extractor import (  # noqa: E402
    ScanCryptoData,
    build_host_lookup,
    extract_scan_crypto_data,
)
from crypto_analysis.kb_lookup import (  # noqa: E402
    KBEntry,
    KnowledgeBase,
    worst_status,
)
from crypto_analysis import normalizer as N  # noqa: E402


# ── Result data classes ───────────────────────────────────────────────────────

@dataclass(frozen=True)
class AlgorithmFinding:
    """A single canonical algorithm found on a specific host/port/service."""
    host_id: str
    ip_address: str
    port_id: Optional[str]
    service_type: str        # ssh / tls / starttls / db_crypto / vpn / quic / mqtt / other / certificate
    canonical_name: str      # normalizer output (matches KB ``name``)
    kb_type: Optional[str]   # algorithm category from KB (symmetric / hash / ...)
    kb_status: Optional[str] # severity from KB (low / medium / high / critical)
    kb_attack: Optional[str] # attack description from KB
    in_kb: bool              # True if name was found in knowledge_base_0.json


@dataclass
class AnalysisRun:
    """Container for a complete analysis run on one scan."""
    scan_id: str
    total_algorithms: int = 0
    unique_algorithms: int = 0
    worst_severity: str = "low"
    findings: List[AlgorithmFinding] = field(default_factory=list)


# ── Analyzer ──────────────────────────────────────────────────────────────────

class CryptoAnalyzer:
    """Main pipeline: extract → normalize → KB lookup → findings.

    Parameters
    ----------
    db : Database
        The discovery database (SQLite or PostgreSQL).
    kb_path : str | None
        Path to ``knowledge_base_0.json``.  If *None*, the default
        path relative to the project root is used.
    kb : KnowledgeBase | None
        Pre-loaded knowledge base (takes priority over *kb_path*).
    """

    def __init__(
        self,
        db: Database,
        *,
        kb_path: Optional[str] = None,
        kb: Optional[KnowledgeBase] = None,
    ) -> None:
        self.db = db
        self.kb_filename: Optional[str] = None
        if kb is not None:
            self.kb = kb
        else:
            if kb_path is None:
                kb_path = os.path.join(
                    os.path.dirname(__file__), "..", "knowledge_base_0.json"
                )
            self.kb = KnowledgeBase.from_file(kb_path)
            self.kb_filename = os.path.basename(kb_path)

    # ── Public API ────────────────────────────────────────────────────────

    def analyze(self, scan_id: str) -> AnalysisRun:
        """Run the full analysis pipeline for one scan.

        Returns an :class:`AnalysisRun` with all findings.
        """
        data = extract_scan_crypto_data(self.db, scan_id)
        host_map = build_host_lookup(data)
        findings: List[AlgorithmFinding] = []

        findings.extend(self._analyze_ssh(data.ssh_results, host_map))
        findings.extend(self._analyze_tls(data.tls_results, host_map))
        findings.extend(self._analyze_starttls(data.starttls_results, host_map))
        findings.extend(self._analyze_db_crypto(data.db_crypto_results, host_map))
        findings.extend(self._analyze_vpn(data.vpn_results, host_map))
        findings.extend(self._analyze_quic(data.quic_results, host_map))
        findings.extend(self._analyze_mqtt(data.mqtt_results, host_map))
        findings.extend(self._analyze_other(data.other_services_results, host_map))
        findings.extend(self._analyze_smb(data.smb_results, host_map))
        findings.extend(self._analyze_certificates(data.certificate_results, host_map))

        all_statuses = [f.kb_status for f in findings if f.kb_status]
        unique_names = {f.canonical_name for f in findings}

        run = AnalysisRun(
            scan_id=scan_id,
            total_algorithms=len(findings),
            unique_algorithms=len(unique_names),
            worst_severity=worst_status(all_statuses) if all_statuses else "low",
            findings=findings,
        )
        return run

    def save(self, run: AnalysisRun) -> str:
        """Persist an :class:`AnalysisRun` to the database.

        Creates one row in ``crypto_analysis_run`` and one row per finding
        in ``crypto_algorithm_finding``.  Returns the *run_id*.
        """
        run_id = self.db.insert_crypto_analysis_run(
            scan_id=run.scan_id,
            total_algorithms=run.total_algorithms,
            unique_algorithms=run.unique_algorithms,
            worst_severity=run.worst_severity,
            kb_filename=self.kb_filename,
        )
        if run.findings:
            self.db.insert_crypto_findings(run_id=run_id, findings=run.findings)
        return run_id

    # ── Per-service analyzers ─────────────────────────────────────────────

    def _make_finding(
        self,
        host_id: str,
        host_map: Dict[str, str],
        port_id: Optional[str],
        service_type: str,
        canonical_name: str,
    ) -> AlgorithmFinding:
        """Build an :class:`AlgorithmFinding` by doing a KB lookup."""
        entry: Optional[KBEntry] = self.kb.lookup(canonical_name)
        return AlgorithmFinding(
            host_id=host_id,
            ip_address=host_map.get(host_id, "unknown"),
            port_id=port_id,
            service_type=service_type,
            canonical_name=canonical_name,
            kb_type=entry.type if entry else None,
            kb_status=entry.status if entry else None,
            kb_attack=entry.attack if entry else None,
            in_kb=entry is not None,
        )

    def _findings_from_names(
        self,
        names: List[str],
        host_id: str,
        host_map: Dict[str, str],
        port_id: Optional[str],
        service_type: str,
        seen: Optional[set] = None,
    ) -> List[AlgorithmFinding]:
        """Convert a list of canonical names to findings.

        Deduplicates by ``(host_id, port_id, service_type, name)``.
        An external *seen* set can be passed so that deduplication spans
        multiple calls for the same endpoint (e.g. across TLS cipher
        suites on the same port).
        """
        if seen is None:
            seen = set()
        results: List[AlgorithmFinding] = []
        for name in names:
            key = (host_id, port_id, service_type, name)
            if key in seen:
                continue
            seen.add(key)
            results.append(
                self._make_finding(host_id, host_map, port_id, service_type, name)
            )
        return results

    # ── SSH ───────────────────────────────────────────────────────────────

    def _analyze_ssh(
        self,
        ssh_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        for row in ssh_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            seen: set = set()  # shared across all sub-categories for this endpoint

            # Banner → protocol version
            banner = N.normalize_ssh_banner(row.get("banner"))
            if banner:
                findings.extend(
                    self._findings_from_names([banner], hid, host_map, pid, "ssh", seen)
                )

            # KEX algorithms
            kex_raw = row.get("kex_algorithms") or []
            if isinstance(kex_raw, list):
                kex_names = N.normalize_ssh_kex(kex_raw)
                findings.extend(
                    self._findings_from_names(kex_names, hid, host_map, pid, "ssh", seen)
                )

            # Host key algorithms
            hka_raw = row.get("host_key_algorithms") or []
            if isinstance(hka_raw, list):
                hka_names = N.normalize_ssh_host_key_algorithms(hka_raw)
                findings.extend(
                    self._findings_from_names(hka_names, hid, host_map, pid, "ssh", seen)
                )

            # Ciphers (merge both directions, then deduplicate)
            all_cipher_raw: list = []
            for direction in ("ciphers_c2s", "ciphers_s2c"):
                cipher_raw = row.get(direction) or []
                if isinstance(cipher_raw, list):
                    all_cipher_raw.extend(cipher_raw)
            if all_cipher_raw:
                cipher_names = N.normalize_ssh_ciphers(all_cipher_raw)
                findings.extend(
                    self._findings_from_names(cipher_names, hid, host_map, pid, "ssh", seen)
                )

            # MACs (merge both directions, then deduplicate)
            all_mac_raw: list = []
            for direction in ("macs_c2s", "macs_s2c"):
                mac_raw = row.get(direction) or []
                if isinstance(mac_raw, list):
                    all_mac_raw.extend(mac_raw)
            if all_mac_raw:
                mac_names = N.normalize_ssh_macs(all_mac_raw)
                findings.extend(
                    self._findings_from_names(mac_names, hid, host_map, pid, "ssh", seen)
                )

        return findings

    # ── TLS ───────────────────────────────────────────────────────────────

    def _analyze_tls(
        self,
        tls_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        # One seen set per (host_id, port_id) so that algorithms extracted
        # from different cipher suites on the same endpoint are deduplicated.
        seen_per_endpoint: Dict[tuple, set] = {}
        for row in tls_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            ep_key = (hid, pid)
            seen = seen_per_endpoint.setdefault(ep_key, set())

            # TLS version
            ver = N.normalize_tls_version(row.get("tls_version"))
            if ver:
                findings.extend(
                    self._findings_from_names([ver], hid, host_map, pid, "tls", seen)
                )

            # Cipher suite → multiple canonical names
            cipher_names = N.normalize_tls_cipher(
                row.get("cipher_name"), row.get("tls_version")
            )
            if cipher_names:
                findings.extend(
                    self._findings_from_names(cipher_names, hid, host_map, pid, "tls", seen)
                )

        return findings

    # ── STARTTLS ──────────────────────────────────────────────────────────

    def _analyze_starttls(
        self,
        starttls_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        seen_per_endpoint: Dict[tuple, set] = {}
        for row in starttls_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            ep_key = (hid, pid)
            seen = seen_per_endpoint.setdefault(ep_key, set())

            ver = N.normalize_tls_version(row.get("tls_version"))
            if ver:
                findings.extend(
                    self._findings_from_names([ver], hid, host_map, pid, "starttls", seen)
                )

            cipher_names = N.normalize_tls_cipher(
                row.get("cipher_name"), row.get("tls_version")
            )
            if cipher_names:
                findings.extend(
                    self._findings_from_names(cipher_names, hid, host_map, pid, "starttls", seen)
                )

        return findings

    # ── DB crypto (PostgreSQL / MySQL / etc.) ─────────────────────────────

    def _analyze_db_crypto(
        self,
        db_crypto_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        seen_per_endpoint: Dict[tuple, set] = {}
        for row in db_crypto_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            ep_key = (hid, pid)
            seen = seen_per_endpoint.setdefault(ep_key, set())

            # Plaintext detection
            pt = N.detect_plaintext_service(
                service=row.get("service"),
                error=row.get("error"),
                supports_tls=row.get("supports_tls"),
                tls_version=row.get("tls_version"),
                cipher_name=row.get("cipher_name"),
            )
            if pt:
                findings.extend(
                    self._findings_from_names([pt], hid, host_map, pid, "db_crypto", seen)
                )

            # If it has TLS info, analyze cipher + version
            ver = N.normalize_tls_version(row.get("tls_version"))
            if ver:
                findings.extend(
                    self._findings_from_names([ver], hid, host_map, pid, "db_crypto", seen)
                )

            cipher_names = N.normalize_tls_cipher(
                row.get("cipher_name"), row.get("tls_version")
            )
            if cipher_names:
                findings.extend(
                    self._findings_from_names(cipher_names, hid, host_map, pid, "db_crypto", seen)
                )

        return findings

    # ── VPN ───────────────────────────────────────────────────────────────

    def _analyze_vpn(
        self,
        vpn_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        # Collect VPN algo names per (host, port) — each endpoint gets its
        # own findings.  This ensures WireGuard algos stay on port 51820
        # and OpenVPN on 1194, instead of being merged together on the
        # first port seen.  IKE (500) and IKE-NATT (4500) will produce
        # separate findings per port, which is correct since they are
        # distinct endpoints.
        per_endpoint: Dict[tuple, List[str]] = {}  # (hid, port_id) → names
        for row in vpn_results:
            # Skip failed probes — no_response means the service wasn't detected
            if not row.get("success", False):
                continue
            hid = row["host_id"]
            pid = row.get("port_id")
            vpn_names = N.normalize_vpn_metadata(
                row.get("service"), row.get("metadata")
            )
            if vpn_names:
                key = (hid, pid)
                per_endpoint.setdefault(key, []).extend(vpn_names)

        findings: List[AlgorithmFinding] = []
        for (hid, pid), names in per_endpoint.items():
            findings.extend(
                self._findings_from_names(names, hid, host_map, pid, "vpn")
            )
        return findings

    # ── QUIC ──────────────────────────────────────────────────────────────

    def _analyze_quic(
        self,
        quic_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        seen_per_endpoint: Dict[tuple, set] = {}
        for row in quic_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            ep_key = (hid, pid)
            seen = seen_per_endpoint.setdefault(ep_key, set())
            versions_raw = row.get("versions") or []
            if isinstance(versions_raw, list):
                quic_names = N.normalize_quic_versions(versions_raw)
                findings.extend(
                    self._findings_from_names(quic_names, hid, host_map, pid, "quic", seen)
                )
        return findings

    # ── MQTT ──────────────────────────────────────────────────────────────

    def _analyze_mqtt(
        self,
        mqtt_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        seen_per_endpoint: Dict[tuple, set] = {}
        for row in mqtt_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            ep_key = (hid, pid)
            seen = seen_per_endpoint.setdefault(ep_key, set())

            # Plaintext detection
            pt = N.detect_plaintext_service(
                service=row.get("service"),
                error=row.get("error"),
                tls_version=row.get("tls_version"),
                cipher_name=row.get("cipher_name"),
            )
            if pt:
                findings.extend(
                    self._findings_from_names([pt], hid, host_map, pid, "mqtt", seen)
                )

            ver = N.normalize_tls_version(row.get("tls_version"))
            if ver:
                findings.extend(
                    self._findings_from_names([ver], hid, host_map, pid, "mqtt", seen)
                )

            cipher_names = N.normalize_tls_cipher(
                row.get("cipher_name"), row.get("tls_version")
            )
            if cipher_names:
                findings.extend(
                    self._findings_from_names(cipher_names, hid, host_map, pid, "mqtt", seen)
                )

        return findings

    # ── Other services ────────────────────────────────────────────────────

    def _analyze_other(
        self,
        other_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        seen_per_endpoint: Dict[tuple, set] = {}
        for row in other_results:
            hid = row["host_id"]
            pid = row.get("port_id")
            ep_key = (hid, pid)
            seen = seen_per_endpoint.setdefault(ep_key, set())

            # Plaintext detection — pass metadata so canonical_name injected
            # by nmap plaintext TCP detection is respected.
            metadata_raw = row.get("metadata")
            if isinstance(metadata_raw, str):
                import json as _json
                try:
                    metadata_raw = _json.loads(metadata_raw)
                except Exception:
                    metadata_raw = {}
            pt = N.detect_plaintext_service(
                service=row.get("service"),
                error=row.get("error"),
                tls_version=row.get("tls_version"),
                cipher_name=row.get("cipher_name"),
                metadata=metadata_raw if isinstance(metadata_raw, dict) else None,
            )
            if pt:
                findings.extend(
                    self._findings_from_names([pt], hid, host_map, pid, "other", seen)
                )

            ver = N.normalize_tls_version(row.get("tls_version"))
            if ver:
                findings.extend(
                    self._findings_from_names([ver], hid, host_map, pid, "other", seen)
                )

            cipher_names = N.normalize_tls_cipher(
                row.get("cipher_name"), row.get("tls_version")
            )
            if cipher_names:
                findings.extend(
                    self._findings_from_names(cipher_names, hid, host_map, pid, "other", seen)
                )

        return findings

    # ── SMB ───────────────────────────────────────────────────────────────

    def _analyze_smb(
        self,
        smb_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        findings: List[AlgorithmFinding] = []
        seen_per_host: Dict[str, set] = {}
        for row in smb_results:
            if not row.get("success"):
                continue
            hid = row["host_id"]
            pid = row.get("port_id")
            seen = seen_per_host.setdefault(hid, set())
            names = N.normalize_smb(
                smb1_supported=bool(row.get("smb1_supported")),
                signing_required=bool(row.get("signing_required")),
                signing_enabled=bool(row.get("signing_enabled")),
            )
            findings.extend(
                self._findings_from_names(names, hid, host_map, pid, "smb", seen)
            )
        return findings

    # ── Certificates ──────────────────────────────────────────────────────

    def _analyze_certificates(
        self,
        cert_results: List[Dict[str, Any]],
        host_map: Dict[str, str],
    ) -> List[AlgorithmFinding]:
        # Deduplicate across certificate sources: the same cert on a given
        # (host, port) may be reported by both tls_analysis and
        # other_services.  We track (host_id, port_id, canonical_name) to
        # avoid counting the same algorithm twice for the same endpoint.
        seen: set[tuple] = set()
        findings: List[AlgorithmFinding] = []

        for row in cert_results:
            hid = row["host_id"]
            pid = row.get("port_id")

            names: List[str] = []

            # Signature algorithm
            sig = N.normalize_cert_signature(row.get("signature_algorithm"))
            if sig:
                names.append(sig)

            # Public key type + bits
            key_name = N.normalize_cert_key(
                row.get("public_key_type"), row.get("public_key_bits")
            )
            if key_name:
                names.append(key_name)

            for name in names:
                key = (hid, pid, name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self._make_finding(hid, host_map, pid, "certificate", name)
                )

        return findings
