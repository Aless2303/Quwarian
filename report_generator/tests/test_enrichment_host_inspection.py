"""Tests for credentialed host-inspection enrichment in enrich_finding.

Verifies that finding enrichment attaches detected runtime context and the
reactive remediation validation, and that reports WITHOUT inspection data are
completely unaffected.
"""
from __future__ import annotations

from report_generator.enrichment import enrich_finding


def _finding(canonical, ip, port, service_type="tls", kb_type="hash", severity="high"):
    # Remediation validation only runs for findings flagged weak; default to a
    # weak severity so these tests exercise the validation path.
    return {
        "canonical_name": canonical,
        "ip_address": ip,
        "port": port,
        "protocol": "tcp",
        "service_type": service_type,
        "kb_type": kb_type,
        "kb_status": severity,
        "kb_attack": None,
        "advice": "Generic KB advice.",
    }


class TestNoInspection:
    def test_fields_present_but_none(self):
        f = _finding("SHA-1", "1.2.3.4", 443)
        enrich_finding(f)
        assert f["host_runtime"] is None
        assert f["host_exposure"] is None
        assert f["remediation_status"] is None
        assert f["remediation_note"] is None

    def test_inspection_for_other_host_ignored(self):
        hi = {("9.9.9.9", "tcp", 443): {"exposure": "network", "runtimes": [{"name": "openssl", "version": "1.0.2k"}]}}
        f = _finding("TLS 1.0", "1.2.3.4", 443, service_type="tls", kb_type="protocol")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] is None  # different IP -> no match


class TestValidatedNoUpgrade:
    def test_sha1_on_legacy_jdk_validated(self):
        hi = {("10.0.10.5", "tcp", 8443): {
            "exposure": "network", "process_name": "java",
            "runtimes": [{"name": "jdk", "version": "1.8.0_292"}],
        }}
        f = _finding("SHA-1", "10.0.10.5", 8443)
        enrich_finding(f, host_inspection=hi)
        assert f["host_runtime"] == "jdk"
        assert f["host_runtime_version"] == "1.8.0_292"
        assert f["host_exposure"] == "network"
        assert f["host_process"] == "java"
        assert f["remediation_status"] == "validated"
        assert "no runtime upgrade required" in f["remediation_note"]


class TestPrerequisiteUpgrade:
    def test_pq_kem_on_old_openssl_prerequisite(self):
        # ECDH-P256 is quantum-vulnerable; the ML-KEM hybrid target needs OpenSSL
        # 3.5, so on 3.0.2 the verdict is a genuine prerequisite (upgrade for PQ).
        hi = {("10.0.10.7", "tcp", 443): {
            "exposure": "network", "process_name": "nginx",
            "runtimes": [{"name": "openssl", "version": "3.0.2"}],
        }}
        f = _finding("ECDH-P256", "10.0.10.7", 443, service_type="tls", kb_type="kem")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] == "prerequisite"
        assert "3.5.0" in f["remediation_note"]
        assert "ECDH-P256" in f["remediation_note"]  # correlated with the weak primitive

    def test_tls10_on_modern_openssl_validated(self):
        hi = {("10.0.10.8", "tcp", 443): {
            "exposure": "network", "runtimes": [{"name": "openssl", "version": "3.0.2"}],
        }}
        f = _finding("TLS 1.0", "10.0.10.8", 443, service_type="tls", kb_type="protocol")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] == "validated"


class TestLocalhostExposureSurfaced:
    def test_localhost_service_exposure_attached(self):
        hi = {("10.0.10.5", "tcp", 5432): {
            "exposure": "localhost", "process_name": "postgres",
            "runtimes": [{"name": "openssl", "version": "1.1.1f"}],
        }}
        f = _finding("SHA-1", "10.0.10.5", 5432, service_type="db_crypto")
        enrich_finding(f, host_inspection=hi)
        assert f["host_exposure"] == "localhost"


class TestReportRendering:
    """The host-inspection fields render into the HTML report finding card."""

    def _render(self, finding):
        from report_generator.collector import ReportData, ReportFinding, ReportSummary
        from report_generator.renderer import HtmlRenderer
        rf = ReportFinding(
            finding_id="CPT-001", canonical_name=finding["canonical_name"],
            severity="High", severity_raw="high", ip_address=finding["ip_address"],
            port=finding["port"], protocol="tcp", service_type=finding["service_type"],
            kb_type=finding["kb_type"], kb_attack=None, oid=None,
            advice=finding.get("advice"), in_kb=True,
            host_runtime=finding.get("host_runtime"),
            host_runtime_version=finding.get("host_runtime_version"),
            host_exposure=finding.get("host_exposure"),
            host_process=finding.get("host_process"),
            remediation_status=finding.get("remediation_status"),
            remediation_note=finding.get("remediation_note"),
        )
        data = ReportData(scan_id="s", run_id="r", findings=[rf], summary=ReportSummary())
        return HtmlRenderer().render(data)

    def test_prerequisite_rendered(self):
        f = _finding("TLS 1.0", "10.0.10.7", 443, service_type="tls", kb_type="protocol")
        f.update({
            "host_runtime": "openssl", "host_runtime_version": "1.0.2k",
            "host_exposure": "network", "host_process": "nginx",
            "remediation_status": "prerequisite",
            "remediation_note": "Step 1 — upgrade OpenSSL to 1.1.1 or newer. Step 2 — then migrate to TLS 1.3.",
        })
        html = self._render(f)
        assert "Credentialed Host Inspection" in html
        assert "openssl 1.0.2k" in html
        assert "Remediation Validation" in html
        assert "Step 1" in html

    def test_no_inspection_no_section(self):
        f = _finding("SHA-1", "1.2.3.4", 443)
        html = self._render(f)
        assert "Credentialed Host Inspection" not in html
        assert "Remediation Validation" not in html


class TestSeverityGateAndDomain:
    """New scoping: only weak findings get a validation, and cross-domain /
    untracked replacements are suppressed instead of printing noise."""

    def test_low_severity_finding_gets_acceptable_note(self):
        # SSHv2 itself is acceptable (low). Inspection ran, so we still SAY
        # something: nothing to migrate, runtime is fine.
        hi = {("10.3.50.114", "tcp", 22): {
            "exposure": "network", "runtimes": [{"name": "openssh", "version": "8.9p1"}],
        }}
        f = _finding("SSHv2", "10.3.50.114", 22, service_type="ssh",
                     kb_type="protocol", severity="low")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] == "validated"
        assert "already considered acceptable" in f["remediation_note"]
        assert "openssh 8.9p1" in f["remediation_note"]

    def test_plaintext_protocol_to_secure_variant(self):
        # A plaintext/legacy protocol resolves to its secure variant (a service
        # change), NOT a misleading "TLS 1.3 on OpenSSH". Validated + coherent.
        hi = {("10.3.50.114", "tcp", 22): {
            "exposure": "network", "runtimes": [{"name": "openssh", "version": "8.9p1"}],
        }}
        f = _finding("SSHv1", "10.3.50.114", 22, service_type="ssh",
                     kb_type="protocol", severity="critical")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] == "validated"
        assert "library-version limitation" in f["remediation_note"]

    def test_no_runtime_service_still_gets_note(self):
        # socat has no crypto runtime mapping -> host_process set, no runtime.
        # A weak finding must still state that validation was not possible.
        hi = {("10.3.50.8", "tcp", 1435): {
            "exposure": "network", "process_name": "socat", "runtimes": [],
        }}
        f = _finding("SHA-1", "10.3.50.8", 1435, service_type="tls",
                     kb_type="hash", severity="critical")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] == "unknown"
        assert "socat" in f["remediation_note"]
        assert "could not be automatically validated" in f["remediation_note"]

    def test_weak_ssh_cipher_validated_on_openssh(self):
        # A weak SSH cipher maps to AES-GCM, which OpenSSH DOES track -> validated.
        hi = {("10.0.10.5", "tcp", 22): {
            "exposure": "network", "runtimes": [{"name": "openssh", "version": "8.9p1"}],
        }}
        f = _finding("3des-cbc", "10.0.10.5", 22, service_type="ssh",
                     kb_type="ssh_config", severity="high")
        enrich_finding(f, host_inspection=hi)
        assert f["remediation_status"] == "validated"
        assert "3des-cbc" in f["remediation_note"]
