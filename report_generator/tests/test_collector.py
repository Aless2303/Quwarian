"""Comprehensive tests for report_generator.collector.

Tests cover:
  - severity_label() mapping
  - _ip_sort_key() numeric ordering
  - ReportCollector._enrich_sort_and_assign() (enrichment, sorting, ID assignment)
  - ReportCollector._compute_summary() (severity counts, host stats, top algos, service breakdown)
  - ReportCollector.collect() end-to-end with mock DB
  - Edge cases: empty findings, unknown algorithms, missing ports
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from report_generator.collector import (
    AlgorithmCount,
    HostSummary,
    ReportCollector,
    ReportData,
    ReportFinding,
    ReportSummary,
    _ip_sort_key,
    _severity_sort_key,
    severity_label,
)
from crypto_analysis.kb_lookup import DeviceAdvice, KBEntry, KnowledgeBase


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _make_kb(entries: Optional[List[Dict[str, Any]]] = None) -> KnowledgeBase:
    """Build a minimal KnowledgeBase from raw dicts."""
    if entries is None:
        entries = [
            {
                "type": "asymmetric",
                "name": "DH-1024",
                "status": "critical",
                "attack": "Shor's algorithm",
                "oid": "1.2.840.10046.2.1",
                "advice": {
                    "server": {
                        "recommendation": "Upgrade to DH-3072 or ECDH.",
                        "estimated_time": "2-4 hours",
                        "steps": "1. Identify services. 2. Upgrade.",
                    },
                    "router": {
                        "recommendation": "Reconfigure IPsec with DH group 15+.",
                        "estimated_time": "4-8 hours",
                        "steps": "1. Backup. 2. Change group.",
                    },
                },
            },
            {
                "type": "hash",
                "name": "SHA-1",
                "status": "critical",
                "attack": "Classical collision + Grover's",
                "oid": "1.3.14.3.2.26",
                "advice": {
                    "server": {
                        "recommendation": "Migrate to SHA-256 or SHA-384.",
                        "estimated_time": "1-2 hours",
                        "steps": "1. Update config. 2. Test.",
                    },
                },
            },
            {
                "type": "symmetric",
                "name": "AES-128",
                "status": "medium",
                "attack": "Grover's algorithm",
                "oid": "2.16.840.1.101.3.4.1.2",
                "advice": {
                    "server": {
                        "recommendation": "Upgrade to AES-256.",
                        "estimated_time": "2 hours",
                        "steps": "1. Edit config. 2. Restart.",
                    },
                    "general": {
                        "recommendation": "Use AES-256 for post-quantum safety.",
                        "estimated_time": "1-3 hours",
                        "steps": "Steps vary by device.",
                    },
                },
            },
            {
                "type": "symmetric",
                "name": "AES-256",
                "status": "low",
                "oid": "2.16.840.1.101.3.4.1.42",
                "advice": {
                    "general": "NIST-approved. No immediate action needed.",
                },
            },
            {
                "type": "asymmetric",
                "name": "RSA-2048",
                "status": "high",
                "attack": "Shor's algorithm",
                "oid": "1.2.840.113549.1.1.1",
                "advice": {
                    "server": {
                        "recommendation": "Migrate to RSA-3072+ or ECC.",
                        "estimated_time": "3-6 hours",
                        "steps": "1. Generate new keys. 2. Deploy.",
                    },
                },
            },
            {
                "type": "protocol",
                "name": "TLSv1.0",
                "status": "critical",
                "attack": "BEAST, POODLE, DROWN",
                "oid": None,
                "advice": {
                    "server": {
                        "recommendation": "Disable TLSv1.0, use TLSv1.2+.",
                        "estimated_time": "1 hour",
                        "steps": "1. Edit TLS config. 2. Restart.",
                    },
                },
            },
        ]
    return KnowledgeBase.from_raw(entries)


def _make_raw_finding(
    *,
    ip: str = "10.0.10.1",
    canonical: str = "AES-256",
    status: str = "low",
    tip: str = "symmetric",
    atac: Optional[str] = None,
    service: str = "tls",
    port: Optional[int] = 443,
    protocol: Optional[str] = "tcp",
    in_kb: bool = True,
    host_id: str = "h1",
    port_id: Optional[str] = "p1",
) -> Dict[str, Any]:
    return {
        "id": "finding-uuid",
        "run_id": "run-uuid",
        "host_id": host_id,
        "ip_address": ip,
        "port_id": port_id,
        "service_type": service,
        "canonical_name": canonical,
        "kb_type": tip,
        "kb_status": status,
        "kb_attack": atac,
        "in_kb": in_kb,
        "port": port,
        "protocol": protocol,
    }


def _make_collector(kb: Optional[KnowledgeBase] = None) -> ReportCollector:
    """Build a ReportCollector with a mock DB and optional custom KB."""
    mock_db = MagicMock(spec=["list_crypto_analysis_runs", "list_crypto_findings_for_report"])
    if kb is None:
        kb = _make_kb()
    return ReportCollector(db=mock_db, kb=kb)


# ═══════════════════════════════════════════════════════════════════════════════
#  Test severity_label()
# ═══════════════════════════════════════════════════════════════════════════════

class TestSeverityLabel:
    def test_critical(self):
        assert severity_label("critical") == "Critical"

    def test_high(self):
        assert severity_label("high") == "High"

    def test_medium(self):
        assert severity_label("medium") == "Medium"

    def test_low(self):
        assert severity_label("low") == "Low"

    def test_none(self):
        assert severity_label(None) == "Informational"

    def test_unknown(self):
        assert severity_label("xyz") == "Informational"


# ═══════════════════════════════════════════════════════════════════════════════
#  Test _ip_sort_key()
# ═══════════════════════════════════════════════════════════════════════════════

class TestIpSortKey:
    def test_basic(self):
        assert _ip_sort_key("10.0.10.1") == (10, 0, 10, 1)

    def test_numeric_ordering(self):
        """10.0.10.2 < 10.0.10.19 (numeric, not lexicographic)."""
        assert _ip_sort_key("10.0.10.2") < _ip_sort_key("10.0.10.19")

    def test_different_subnets(self):
        assert _ip_sort_key("10.0.10.1") < _ip_sort_key("10.1.30.1")

    def test_invalid_ip(self):
        result = _ip_sort_key("not-an-ip")
        assert result == (999, 999, 999, 999)

    def test_none_fallback(self):
        result = _ip_sort_key(None)  # type: ignore
        assert result == (999, 999, 999, 999)


# ═══════════════════════════════════════════════════════════════════════════════
#  Test _severity_sort_key()
# ═══════════════════════════════════════════════════════════════════════════════

class TestSeveritySortKey:
    def test_critical_highest(self):
        assert _severity_sort_key("critical") > _severity_sort_key("high")

    def test_high_gt_medium(self):
        assert _severity_sort_key("high") > _severity_sort_key("medium")

    def test_medium_gt_low(self):
        assert _severity_sort_key("medium") > _severity_sort_key("low")

    def test_none_lowest(self):
        assert _severity_sort_key(None) < _severity_sort_key("low")


# ═══════════════════════════════════════════════════════════════════════════════
#  Test enrichment, sorting, and ID assignment
# ═══════════════════════════════════════════════════════════════════════════════

class TestEnrichSortAssign:
    """Test ReportCollector._enrich_sort_and_assign()."""

    def test_basic_enrichment(self):
        collector = _make_collector()
        raw = [_make_raw_finding(canonical="AES-128", status="medium")]
        findings = collector._enrich_sort_and_assign(raw)
        assert len(findings) == 1
        f = findings[0]
        assert f.finding_id == "CPT-001"
        assert f.canonical_name == "AES-128"
        assert f.severity == "Medium"
        assert f.severity_raw == "medium"
        assert f.oid == "2.16.840.1.101.3.4.1.2"
        assert f.advice == "Upgrade to AES-256."

    def test_oid_from_kb(self):
        collector = _make_collector()
        raw = [_make_raw_finding(canonical="DH-1024", status="critical")]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].oid == "1.2.840.10046.2.1"

    def test_advice_default_device_server(self):
        """Default device_type is 'server', so advice should come from server."""
        collector = _make_collector()
        raw = [_make_raw_finding(canonical="DH-1024", status="critical")]
        findings = collector._enrich_sort_and_assign(raw)
        assert "DH-3072" in findings[0].advice

    def test_advice_fallback_to_general(self):
        """If device_type not in advice, fallback to 'general'."""
        collector = _make_collector()
        collector.device_type = "switch"  # AES-256 only has 'general' advice
        raw = [_make_raw_finding(canonical="AES-256", status="low")]
        findings = collector._enrich_sort_and_assign(raw)
        assert "NIST-approved" in findings[0].advice

    def test_advice_custom_device_type(self):
        """Router advice should be returned when device_type='router'."""
        collector = _make_collector()
        collector.device_type = "router"
        raw = [_make_raw_finding(canonical="DH-1024", status="critical")]
        findings = collector._enrich_sort_and_assign(raw)
        assert "IPsec" in findings[0].advice

    def test_unknown_algorithm_no_advice(self):
        """Algorithm not in KB → oid=None, advice=None."""
        collector = _make_collector()
        raw = [_make_raw_finding(canonical="_unknown_xyz", status=None, in_kb=False)]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].oid is None
        assert findings[0].advice is None
        assert findings[0].in_kb is False
        assert findings[0].severity == "Informational"

    def test_sorting_severity_descending(self):
        """Critical findings come before Medium before Low."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="AES-256", status="low", ip="10.0.0.1"),
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.0.0.1"),
            _make_raw_finding(canonical="AES-128", status="medium", ip="10.0.0.1"),
        ]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].severity == "Critical"
        assert findings[1].severity == "Medium"
        assert findings[2].severity == "Low"

    def test_sorting_ip_ascending_within_severity(self):
        """Same severity → sort by IP ascending."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.3.50.105"),
            _make_raw_finding(canonical="SHA-1", status="critical", ip="10.0.10.1"),
        ]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].ip_address == "10.0.10.1"
        assert findings[1].ip_address == "10.3.50.105"

    def test_sorting_port_ascending_within_ip(self):
        """Same severity + same IP → sort by port ascending."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.0.0.1", port=636),
            _make_raw_finding(canonical="SHA-1", status="critical", ip="10.0.0.1", port=22),
        ]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].port == 22
        assert findings[1].port == 636

    def test_finding_ids_sequential(self):
        """Finding IDs are CPT-001, CPT-002, etc."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical"),
            _make_raw_finding(canonical="AES-128", status="medium"),
            _make_raw_finding(canonical="AES-256", status="low"),
        ]
        findings = collector._enrich_sort_and_assign(raw)
        assert [f.finding_id for f in findings] == ["CPT-001", "CPT-002", "CPT-003"]

    def test_port_none_sorts_as_zero(self):
        """Findings without a port sort as port=0 (before port 22)."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.0.0.1", port=22),
            _make_raw_finding(
                canonical="SHA-1", status="critical", ip="10.0.0.1",
                port=None, port_id=None, protocol=None,
            ),
        ]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].port is None  # port None → sorts first
        assert findings[1].port == 22

    def test_empty_input(self):
        collector = _make_collector()
        findings = collector._enrich_sort_and_assign([])
        assert findings == []

    def test_preserves_service_type(self):
        collector = _make_collector()
        raw = [_make_raw_finding(canonical="DH-1024", status="critical", service="ssh")]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].service_type == "ssh"

    def test_preserves_port_and_protocol(self):
        collector = _make_collector()
        raw = [_make_raw_finding(canonical="DH-1024", status="critical", port=636, protocol="tcp")]
        findings = collector._enrich_sort_and_assign(raw)
        assert findings[0].port == 636
        assert findings[0].protocol == "tcp"


# ═══════════════════════════════════════════════════════════════════════════════
#  Test statistics & summary
# ═══════════════════════════════════════════════════════════════════════════════

class TestComputeSummary:
    """Test ReportCollector._compute_summary()."""

    def _build_findings(self) -> List[ReportFinding]:
        """Shortcut to get sorted findings for summary tests."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.0.0.1", port=22, service="ssh"),
            _make_raw_finding(canonical="SHA-1", status="critical", ip="10.0.0.1", port=443, service="tls"),
            _make_raw_finding(canonical="TLSv1.0", status="critical", ip="10.0.0.2", port=443, service="tls"),
            _make_raw_finding(canonical="RSA-2048", status="high", ip="10.0.0.1", port=443, service="certificate"),
            _make_raw_finding(canonical="AES-128", status="medium", ip="10.0.0.2", port=22, service="ssh"),
            _make_raw_finding(canonical="AES-256", status="low", ip="10.0.0.2", port=443, service="tls"),
        ]
        return collector._enrich_sort_and_assign(raw)

    def test_total_findings(self):
        collector = _make_collector()
        findings = self._build_findings()
        summary = collector._compute_summary(findings)
        assert summary.total_findings == 6

    def test_severity_counts(self):
        collector = _make_collector()
        findings = self._build_findings()
        summary = collector._compute_summary(findings)
        assert summary.critical_count == 3
        assert summary.high_count == 1
        assert summary.medium_count == 1
        assert summary.low_count == 1
        assert summary.informational_count == 0

    def test_host_summaries(self):
        collector = _make_collector()
        findings = self._build_findings()
        summary = collector._compute_summary(findings)
        assert len(summary.hosts) == 2
        # 10.0.0.1 has 3 findings, 10.0.0.2 has 3 findings — sorted by total desc then IP
        h1, h2 = summary.hosts
        assert h1.ip_address == "10.0.0.1"
        assert h1.total == 3
        assert h1.critical == 2
        assert h1.high == 1
        assert h2.ip_address == "10.0.0.2"
        assert h2.total == 3
        assert h2.critical == 1
        assert h2.medium == 1
        assert h2.low == 1

    def test_top_algorithms(self):
        collector = _make_collector()
        findings = self._build_findings()
        summary = collector._compute_summary(findings)
        # All algorithms appear once, so top 6 all have count=1
        assert len(summary.top_algorithms) == 6
        algo_names = {a.canonical_name for a in summary.top_algorithms}
        assert "DH-1024" in algo_names
        assert "AES-256" in algo_names

    def test_top_algorithms_limited_to_10(self):
        """Even with 15 distinct algorithms, top_algorithms has max 10."""
        collector = _make_collector(kb=_make_kb())
        raw = [
            _make_raw_finding(canonical=f"ALGO-{i}", status="low", ip=f"10.0.0.{i}")
            for i in range(15)
        ]
        findings = collector._enrich_sort_and_assign(raw)
        summary = collector._compute_summary(findings)
        assert len(summary.top_algorithms) <= 10

    def test_service_breakdown(self):
        collector = _make_collector()
        findings = self._build_findings()
        summary = collector._compute_summary(findings)
        assert summary.service_breakdown["ssh"] == 2
        assert summary.service_breakdown["tls"] == 3
        assert summary.service_breakdown["certificate"] == 1

    def test_empty_findings(self):
        collector = _make_collector()
        summary = collector._compute_summary([])
        assert summary.total_findings == 0
        assert summary.critical_count == 0
        assert summary.hosts == []
        assert summary.top_algorithms == []
        assert summary.service_breakdown == {}

    def test_host_summary_sorted_by_total_desc(self):
        """Host with more findings comes first."""
        collector = _make_collector()
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.0.0.99"),
            _make_raw_finding(canonical="SHA-1", status="critical", ip="10.0.0.1"),
            _make_raw_finding(canonical="AES-128", status="medium", ip="10.0.0.1"),
            _make_raw_finding(canonical="AES-256", status="low", ip="10.0.0.1"),
        ]
        findings = collector._enrich_sort_and_assign(raw)
        summary = collector._compute_summary(findings)
        assert summary.hosts[0].ip_address == "10.0.0.1"  # 3 findings
        assert summary.hosts[0].total == 3
        assert summary.hosts[1].ip_address == "10.0.0.99"  # 1 finding
        assert summary.hosts[1].total == 1


# ═══════════════════════════════════════════════════════════════════════════════
#  Test collect() end-to-end with mock DB
# ═══════════════════════════════════════════════════════════════════════════════

class TestCollectEndToEnd:
    """Test the full collect() pipeline with a mocked DB."""

    def _setup_mock_db(self, raw_findings: List[Dict[str, Any]]) -> MagicMock:
        mock_db = MagicMock()
        mock_db.list_crypto_analysis_runs.return_value = [
            {
                "id": "run-abc-123",
                "scan_id": "scan-xyz-789",
                "created_at": "2026-03-03T12:00:00",
                "total_algorithms": len(raw_findings),
                "unique_algorithms": len({f["canonical_name"] for f in raw_findings}),
                "worst_severity": "critical",
            }
        ]
        mock_db.list_crypto_findings_for_report.return_value = raw_findings
        return mock_db

    def test_collect_basic(self):
        raw = [
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.0.0.1", port=22),
            _make_raw_finding(canonical="AES-256", status="low", ip="10.0.0.2", port=443),
        ]
        mock_db = self._setup_mock_db(raw)
        collector = ReportCollector(db=mock_db, kb=_make_kb())
        report = collector.collect(scan_id="scan-xyz-789")

        assert report.scan_id == "scan-xyz-789"
        assert report.run_id == "run-abc-123"
        assert len(report.findings) == 2
        assert report.findings[0].severity == "Critical"
        assert report.findings[1].severity == "Low"
        assert report.summary.total_findings == 2
        assert report.summary.critical_count == 1
        assert report.summary.low_count == 1

    def test_collect_no_runs(self):
        """If no crypto analysis runs exist, return empty ReportData."""
        mock_db = MagicMock()
        mock_db.list_crypto_analysis_runs.return_value = []
        collector = ReportCollector(db=mock_db, kb=_make_kb())
        report = collector.collect(scan_id="nonexistent")

        assert report.scan_id == "nonexistent"
        assert report.run_id == ""
        assert report.findings == []
        assert report.summary.total_findings == 0

    def test_collect_uses_latest_run(self):
        """When multiple runs exist, the first one (most recent) is used."""
        mock_db = MagicMock()
        mock_db.list_crypto_analysis_runs.return_value = [
            {"id": "run-latest", "scan_id": "s1", "created_at": "2026-03-03", "total_algorithms": 0, "unique_algorithms": 0, "worst_severity": "low"},
            {"id": "run-older", "scan_id": "s1", "created_at": "2026-03-02", "total_algorithms": 0, "unique_algorithms": 0, "worst_severity": "low"},
        ]
        mock_db.list_crypto_findings_for_report.return_value = []
        collector = ReportCollector(db=mock_db, kb=_make_kb())
        report = collector.collect(scan_id="s1")
        assert report.run_id == "run-latest"
        mock_db.list_crypto_findings_for_report.assert_called_once_with("run-latest")

    def test_collect_by_run_id(self):
        raw = [_make_raw_finding(canonical="SHA-1", status="critical", ip="10.0.0.5")]
        mock_db = MagicMock()
        mock_db.list_crypto_findings_for_report.return_value = raw
        collector = ReportCollector(db=mock_db, kb=_make_kb())
        report = collector.collect_by_run_id(scan_id="scan-1", run_id="run-explicit")

        assert report.run_id == "run-explicit"
        assert len(report.findings) == 1
        assert report.findings[0].canonical_name == "SHA-1"

    def test_collect_large_dataset(self):
        """Simulate a moderate-size dataset with multiple hosts and services."""
        raw = []
        algos = [
            ("DH-1024", "critical"),
            ("SHA-1", "critical"),
            ("TLSv1.0", "critical"),
            ("RSA-2048", "high"),
            ("AES-128", "medium"),
            ("AES-256", "low"),
        ]
        for ip_suffix in range(1, 6):
            for algo, status in algos:
                raw.append(
                    _make_raw_finding(
                        canonical=algo,
                        status=status,
                        ip=f"10.0.10.{ip_suffix}",
                        port=22 + ip_suffix,
                        service="ssh" if ip_suffix % 2 else "tls",
                    )
                )
        mock_db = self._setup_mock_db(raw)
        collector = ReportCollector(db=mock_db, kb=_make_kb())
        report = collector.collect(scan_id="scan-big")

        assert report.summary.total_findings == 30
        assert report.summary.critical_count == 15
        assert report.summary.high_count == 5
        assert report.summary.medium_count == 5
        assert report.summary.low_count == 5
        assert len(report.summary.hosts) == 5
        # All hosts have 6 findings each
        for h in report.summary.hosts:
            assert h.total == 6
        # Finding IDs go up to CPT-030
        assert report.findings[-1].finding_id == "CPT-030"

    def test_mixed_severities_correct_order(self):
        """Full pipeline: verify final order is correct."""
        raw = [
            _make_raw_finding(canonical="AES-256", status="low", ip="10.0.0.1", port=443),
            _make_raw_finding(canonical="DH-1024", status="critical", ip="10.3.50.105", port=22),
            _make_raw_finding(canonical="RSA-2048", status="high", ip="10.0.0.1", port=636),
            _make_raw_finding(canonical="SHA-1", status="critical", ip="10.0.0.1", port=443),
            _make_raw_finding(canonical="AES-128", status="medium", ip="10.2.40.234", port=22),
        ]
        mock_db = self._setup_mock_db(raw)
        collector = ReportCollector(db=mock_db, kb=_make_kb())
        report = collector.collect(scan_id="scan-mix")

        severities = [f.severity for f in report.findings]
        assert severities == ["Critical", "Critical", "High", "Medium", "Low"]
        # Among criticals: 10.0.0.1 < 10.3.50.105
        assert report.findings[0].ip_address == "10.0.0.1"
        assert report.findings[1].ip_address == "10.3.50.105"


# ═══════════════════════════════════════════════════════════════════════════════
#  Test ReportFinding dataclass
# ═══════════════════════════════════════════════════════════════════════════════

class TestReportFinding:
    def test_frozen(self):
        f = ReportFinding(
            finding_id="CPT-001", canonical_name="AES-256", severity="Low",
            severity_raw="low", ip_address="10.0.0.1", port=443, protocol="tcp",
            service_type="tls", kb_type="symmetric", kb_attack=None, oid="1.2.3",
            advice="No action.", in_kb=True,
        )
        with pytest.raises(AttributeError):
            f.severity = "High"  # type: ignore

    def test_all_fields(self):
        f = ReportFinding(
            finding_id="CPT-042", canonical_name="DH-1024", severity="Critical",
            severity_raw="critical", ip_address="10.2.40.234", port=22,
            protocol="tcp", service_type="ssh", kb_type="asymmetric",
            kb_attack="Shor's algorithm", oid="1.2.840.10046.2.1",
            advice="Upgrade to DH-3072.", in_kb=True,
        )
        assert f.finding_id == "CPT-042"
        assert f.port == 22
        assert f.protocol == "tcp"


# ═══════════════════════════════════════════════════════════════════════════════
#  Test ReportSummary / HostSummary / AlgorithmCount dataclasses
# ═══════════════════════════════════════════════════════════════════════════════

class TestDataclasses:
    def test_host_summary_defaults(self):
        h = HostSummary(ip_address="10.0.0.1")
        assert h.total == 0
        assert h.critical == 0

    def test_algorithm_count(self):
        a = AlgorithmCount(canonical_name="DH-1024", count=5, severity="Critical", severity_raw="critical")
        assert a.count == 5

    def test_report_summary_defaults(self):
        s = ReportSummary()
        assert s.total_findings == 0
        assert s.hosts == []

    def test_report_data_defaults(self):
        r = ReportData(scan_id="s1", run_id="r1")
        assert r.findings == []
        assert r.summary.total_findings == 0
