"""Tests for analyst-entered (manual) finding merge in the report collector."""
from __future__ import annotations

from crypto_analysis.kb_lookup import KnowledgeBase
from discovery_module.db import Database, DatabaseConfig
from report_generator.collector import ReportCollector


def _kb():
    return KnowledgeBase.from_raw([
        {
            "type": "hash", "name": "SHA-1", "status": "critical",
            "attack": "Collision attacks (SHAttered).",
            "oid": "1.3.14.3.2.26",
            "advice": {"server": {"recommendation": "Migrate to SHA-256.",
                                  "estimated_time": "1h", "steps": "..."}},
        },
    ])


def _collector():
    db = Database(DatabaseConfig(sqlite_path=":memory:"))
    db.ensure_schema()
    return db, ReportCollector(db=db, kb=_kb())


def test_manual_known_algorithm_auto_enriched():
    db, collector = _collector()
    scan_id = db.create_scan(target_input="x")
    db.insert_manual_finding(
        scan_id=scan_id, canonical_name="SHA-1",
        ip_address="10.1.30.162", port=26257, service_type="CockroachDB",
    )
    report = collector.collect(scan_id)
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.is_manual is True
    assert f.canonical_name == "SHA-1"
    assert f.severity_raw == "critical"        # from KB
    assert "SHAttered" in (f.kb_attack or "")  # from KB
    assert "SHA-256" in (f.contextual_advice or "")  # auto-enriched from KB advice
    assert f.finding_id.startswith("CPT-")
    db.close()


def test_manual_unknown_algorithm_graceful():
    db, collector = _collector()
    scan_id = db.create_scan(target_input="x")
    db.insert_manual_finding(
        scan_id=scan_id, canonical_name="SuperSecretCipherX",
        ip_address="10.0.0.9", port=9999, service_type="Hidden",
    )
    report = collector.collect(scan_id)
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.is_manual is True
    assert f.in_kb is False
    assert f.canonical_name == "SuperSecretCipherX"
    db.close()


def test_manual_full_cpt_used_as_is():
    db, collector = _collector()
    scan_id = db.create_scan(target_input="x")
    db.insert_manual_finding(
        scan_id=scan_id, canonical_name="CustomAlgo", severity="high",
        ip_address="10.0.0.5", port=8443, protocol="tcp", service_type="SecretSvc",
        oid="1.2.3.4", algorithm_role="KEX on hidden bus",
        attack_vector="Custom lattice attack",
        recommendation="Switch to ML-KEM-768 per internal policy.",
    )
    report = collector.collect(scan_id)
    f = report.findings[0]
    assert f.severity_raw == "high"
    assert f.oid == "1.2.3.4"
    assert f.algorithm_role == "KEX on hidden bus"
    assert f.kb_attack == "Custom lattice attack"
    # Used as-is: the analyst recommendation is the contextual advice verbatim.
    assert f.contextual_advice == "Switch to ML-KEM-768 per internal policy."
    db.close()


def test_manual_only_no_crypto_run():
    db, collector = _collector()
    scan_id = db.create_scan(target_input="x")
    # No crypto analysis run at all — only a manual finding.
    db.insert_manual_finding(scan_id=scan_id, canonical_name="RC4", ip_address="10.0.0.1")
    report = collector.collect(scan_id)
    assert len(report.findings) == 1
    assert report.findings[0].canonical_name == "RC4"
    db.close()


def test_no_findings_when_empty():
    db, collector = _collector()
    scan_id = db.create_scan(target_input="x")
    report = collector.collect(scan_id)
    assert report.findings == []
    db.close()


def test_override_edits_automatic_finding():
    """An analyst override replaces the displayed severity/text of an auto finding."""
    db, collector = _collector()
    raw = [{
        "canonical_name": "SHA-1", "ip_address": "10.0.10.5", "port": 22,
        "protocol": "tcp", "service_type": "ssh", "kb_status": "critical",
        "kb_attack": None, "in_kb": True,
    }]
    overrides = {
        ("10.0.10.5", 22, "SHA-1"): {
            "severity": "medium",
            "attack_vector": "Custom analyst note on attack.",
            "recommendation": "Per internal waiver, accepted until 2027.",
            "algorithm_role": "Legacy host key signature",
        }
    }
    findings = collector._enrich_sort_and_assign(raw, overrides=overrides)
    assert len(findings) == 1
    f = findings[0]
    assert f.is_overridden is True
    assert f.severity_raw == "medium"           # overridden severity used for sort
    assert f.kb_attack == "Custom analyst note on attack."
    assert f.contextual_advice == "Per internal waiver, accepted until 2027."
    assert f.algorithm_role == "Legacy host key signature"
    db.close()


def test_override_absent_leaves_finding_unchanged():
    db, collector = _collector()
    raw = [{
        "canonical_name": "SHA-1", "ip_address": "10.0.10.5", "port": 22,
        "protocol": "tcp", "service_type": "ssh", "kb_status": "critical",
        "kb_attack": None, "in_kb": True,
    }]
    findings = collector._enrich_sort_and_assign(raw, overrides={})
    assert findings[0].is_overridden is False
    assert findings[0].severity_raw == "critical"
    db.close()
