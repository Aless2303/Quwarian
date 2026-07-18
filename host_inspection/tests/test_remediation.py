"""Tests for reactive cryptographic remediation validation.

These encode the core scoping rule: a runtime upgrade is recommended ONLY when
the specific cryptographic replacement is unsupported — never because of version
age. An old runtime that already supports the replacement yields no upgrade.
"""
from __future__ import annotations

from host_inspection.remediation import (
    STATUS_NOT_APPLICABLE,
    STATUS_PREREQUISITE,
    STATUS_UNKNOWN,
    STATUS_VALIDATED,
    evaluate_remediation,
    lookup_replacement,
)


class TestLookupReplacement:
    def test_sha1_to_sha2(self):
        r = lookup_replacement("SHA-1")
        assert r["replacement_feature"] == "SHA2"

    def test_3des_to_aes(self):
        r = lookup_replacement("3DES")
        assert r["replacement_feature"] == "AES-GCM"

    def test_tdea_alias_to_aes(self):
        r = lookup_replacement("TDEA")
        assert r["replacement_feature"] == "AES-GCM"

    def test_tls10_alias(self):
        # Disabling TLS 1.0/1.1 requires only TLS 1.2 (achievable on essentially
        # every runtime), NOT TLS 1.3 — so the target is TLS 1.2, not TLS 1.3.
        r = lookup_replacement("TLS 1.0")
        assert r["replacement_feature"] == "TLS1.2"

    def test_unknown_returns_none(self):
        assert lookup_replacement("AES-256-GCM") is None

    def test_parenthetical_name_resolves(self):
        # KB canonical names carry a descriptive parenthetical that must still
        # resolve to the bare target key.
        assert lookup_replacement("3DES (Triple DES)")["replacement_feature"] == "AES-GCM"

    def test_parenthetical_validated_on_modern_runtime(self):
        a = evaluate_remediation("3DES (Triple DES)", [{"name": "openssh", "version": "8.9p1"}])
        assert a.status == STATUS_VALIDATED
        assert "AES-256-GCM" in a.note


class TestNoUpgradeWhenReplacementSupported:
    """The user's key rule: old runtime that supports the target -> NO upgrade."""

    def test_legacy_jdk_sha1_to_sha2_no_upgrade(self):
        # SHA-1 should migrate to SHA-2; legacy JDK 8 already supports SHA-2.
        a = evaluate_remediation("SHA-1", [{"name": "jdk", "version": "1.8.0_292"}])
        assert a.status == STATUS_VALIDATED
        assert "no runtime upgrade required" in a.note

    def test_legacy_openssl_3des_to_aes_no_upgrade(self):
        # 3DES -> AES-GCM; even OpenSSL 1.0.2 supports AES-GCM.
        a = evaluate_remediation("3DES", [{"name": "openssl", "version": "1.0.2k"}])
        assert a.status == STATUS_VALIDATED


class TestUpgradeOnlyWhenReplacementUnsupported:
    def test_tls10_to_tls12_validated_on_old_openssl(self):
        # Disabling TLS 1.0 needs only TLS 1.2, which OpenSSL 1.0.2 already has
        # (TLS 1.2 since OpenSSL 1.0.1) -> validated, no upgrade. Fixing the old
        # bug where it demanded a TLS 1.3 upgrade that is not required.
        a = evaluate_remediation("TLS 1.0", [{"name": "openssl", "version": "1.0.2k"}])
        assert a.status == STATUS_VALIDATED
        assert "TLS 1.2" in a.note

    def test_new_openssl_tls10_validated(self):
        # Same finding, modern OpenSSL -> no upgrade, just validated.
        a = evaluate_remediation("TLS 1.0", [{"name": "openssl", "version": "3.0.2"}])
        assert a.status == STATUS_VALIDATED


class TestNotApplicable:
    def test_strong_algorithm_no_replacement(self):
        a = evaluate_remediation("AES-256-GCM", [{"name": "openssl", "version": "3.0.2"}])
        assert a.status == STATUS_NOT_APPLICABLE


class TestUnknownRuntime:
    def test_no_runtime_info(self):
        a = evaluate_remediation("SHA-1", [])
        assert a.status == STATUS_UNKNOWN
        assert a.recommended_label == "SHA-256"

    def test_unparseable_version_universal_fix_still_decides(self):
        # SHA-256 / AES-GCM / TLS 1.2 exist in every current crypto library, so even
        # an unparseable version validates the classical fix rather than punting.
        a = evaluate_remediation("TLS 1.0", [{"name": "openssl", "version": "weird"}])
        assert a.status == STATUS_VALIDATED
        assert "every current" in a.note

    def test_unparseable_version_pq_target_stays_honest(self):
        # A post-quantum target has a real version gate — it must NOT be assumed on
        # an unparseable version; stay unknown/honest instead of inventing support.
        a = evaluate_remediation("ECDH-P256", [{"name": "openssl", "version": "weird"}])
        assert a.status == STATUS_UNKNOWN

    def test_unknown_runtime_universal_fix_decides(self):
        # On infrastructure the tool has never seen (unknown library), a classical
        # universal fix is still validated — the tool decides rather than punting.
        a = evaluate_remediation("SHA-1", [{"name": "rustls", "version": "0.23"}])
        assert a.status == STATUS_VALIDATED
        assert "SHA-256" in a.note


class TestCategoryFallback:
    """Every catalogued weak primitive resolves a replacement via its KB type."""

    def test_unknown_symmetric_cipher_falls_back_to_aes(self):
        # An obscure weak cipher with no explicit entry still resolves by type.
        r = lookup_replacement("Akelarre", kb_type="symmetric")
        assert r["replacement_feature"] == "AES-GCM"

    def test_unknown_hash_falls_back_to_sha2(self):
        r = lookup_replacement("Snefru-256", kb_type="hash")
        assert r["replacement_feature"] == "SHA2"

    def test_uppercase_mac_category(self):
        # KB types like "MAC" are upper-cased; matching is case-insensitive.
        r = lookup_replacement("HMAC-RIPEMD160", kb_type="MAC")
        assert r["replacement_feature"] == "SHA2"

    def test_plaintext_protocol_to_secure_variant(self):
        # Telnet has an explicit entry → SSH (a service change, not "TLS 1.3").
        r = lookup_replacement("Telnet", kb_type="protocol")
        assert r["replacement_feature"] == "secure-variant"
        assert r.get("always_available") is True

    def test_protocol_category_fallback_is_secure_variant(self):
        # An un-listed plaintext protocol falls back to the secure-variant category.
        r = lookup_replacement("SomeUnlistedPlaintextProto", kb_type="protocol")
        assert r["replacement_feature"] == "secure-variant"

    def test_explicit_entry_wins_over_category(self):
        # 3DES has an explicit AES-GCM entry; the symmetric category also maps
        # to AES-GCM, but the explicit label must be used.
        r = lookup_replacement("3DES", kb_type="symmetric")
        assert r["replacement_label"] == "AES-256-GCM"

    def test_no_category_no_match_returns_none(self):
        assert lookup_replacement("Akelarre") is None

    def test_unknown_category_returns_none(self):
        assert lookup_replacement("Merkle-Damgard", kb_type="advanced_crypto") is None

    def test_evaluate_uses_category(self):
        a = evaluate_remediation(
            "Blowfish", [{"name": "openssl", "version": "3.0.2"}], kb_type="symmetric"
        )
        assert a.status == STATUS_VALIDATED
        assert "AES-256-GCM" in a.note


class TestRuntimeGatedSshAndKex:
    def test_weak_ssh_kex_validated_on_modern_openssh(self):
        a = evaluate_remediation(
            "diffie-hellman-group1-sha1", [{"name": "openssh", "version": "8.9p1"}]
        )
        assert a.status == STATUS_VALIDATED

    def test_weak_ssh_kex_prerequisite_on_old_openssh(self):
        # curve25519-sha256 needs OpenSSH >= 6.5.
        a = evaluate_remediation(
            "diffie-hellman-group1-sha1", [{"name": "openssh", "version": "6.0"}]
        )
        assert a.status == STATUS_PREREQUISITE
        assert a.min_version == "6.5"

    def test_dsa_to_ed25519(self):
        r = lookup_replacement("DSA-1024", kb_type="asymmetric")
        assert r["replacement_feature"] == "Ed25519"

    def test_dh_to_x25519_falls_back_when_curve_unsupported(self):
        # X25519 needs OpenSSL >= 1.1.0; on 1.0.2 it is unsupported, but a larger
        # DH group (DH-3072+) is always available -> validated via fallback, NOT a
        # forced runtime upgrade.
        a = evaluate_remediation("DH-1024", [{"name": "openssl", "version": "1.0.2k"}])
        assert a.status == STATUS_VALIDATED
        assert "DH-3072+" in a.note

    def test_dh1024_classically_broken_validated_on_openssh(self):
        # DH-1024 is classically broken (Logjam) -> immediate classical fix
        # (X25519 / DH-3072+), achievable on OpenSSH -> validated.
        a = evaluate_remediation("DH-1024", [{"name": "openssh", "version": "8.9p1"}])
        assert a.status == STATUS_VALIDATED
        assert "X25519" in a.note

    def test_dh2048_is_pq_prerequisite_on_openssh(self):
        # DH-2048 is quantum-vulnerable -> ML-KEM hybrid (like ECDH), NOT a lateral
        # move to classical X25519. OpenSSH 8.9 lacks ML-KEM (needs 9.9) -> prerequisite.
        a = evaluate_remediation("DH-2048", [{"name": "openssh", "version": "8.9p1"}])
        assert a.status == STATUS_PREREQUISITE
        assert "ML-KEM" in a.note and "9.9" in a.note


class TestAsymmetricCoherence:
    """Two distinct cases:
    - classically weak (RSA-1024, DSA) -> stronger classical, validated;
    - quantum-vulnerable but classically OK (ECDH/ECDSA/RSA-2048+) -> PQ target
      (ML-KEM/ML-DSA), with classical interim. No KEX->signature nonsense; a runtime
      lacking PQ support is reported as a prerequisite, not a false 'validated'."""

    def test_ecdh_maps_to_pq_kem_not_signature(self):
        r = lookup_replacement("ECDH-P256")
        assert r["replacement_feature"] == "PQ-KEM-hybrid"  # a KEM, never Ed25519
        assert "interim_label" in r

    def test_ecdsa_maps_to_pq_signature(self):
        r = lookup_replacement("ECDSA-P256")
        assert r["replacement_feature"] == "ML-DSA"  # a PQ signature, not a KEM

    def test_ecdh_prerequisite_for_pq_on_old_runtime(self):
        # ML-KEM needs OpenSSL 3.5; on 3.0.2 -> prerequisite, X25519 interim named.
        a = evaluate_remediation("ECDH-P256", [{"name": "openssl", "version": "3.0.2"}])
        assert a.status == STATUS_PREREQUISITE
        assert "post-quantum" in a.note.lower()
        assert "X25519" in a.note and "3.5.0" in a.note

    def test_ecdh_validated_pq_on_modern_runtime(self):
        # OpenSSL 3.5 has ML-KEM -> validated, use the PQ hybrid directly.
        a = evaluate_remediation("ECDH-P256", [{"name": "openssl", "version": "3.5.0"}])
        assert a.status == STATUS_VALIDATED
        assert "ML-KEM" in a.note

    def test_openssh_pq_interim_names_sntrup761(self):
        # OpenSSH 8.9 lacks ML-KEM (needs 9.9) but HAS sntrup761x25519 (from 8.5):
        # the interim should name that real PQ hybrid, not just classical X25519.
        a = evaluate_remediation("ECDH-P256", [{"name": "openssh", "version": "8.9p1"}])
        assert a.status == STATUS_PREREQUISITE
        assert "sntrup761x25519-sha512" in a.note
        assert "9.9" in a.note

    def test_openssh_too_old_for_pq_interim_uses_classical(self):
        # OpenSSH 8.0 predates sntrup761 (8.5) -> classical interim only, no false
        # claim that a PQ hybrid is available.
        a = evaluate_remediation("ECDH-P256", [{"name": "openssh", "version": "8.0p1"}])
        assert a.status == STATUS_PREREQUISITE
        assert "sntrup761" not in a.note
        assert "X25519" in a.note

    def test_go_has_no_pq_interim_bridge(self):
        # Go has no earlier native PQ hybrid before ML-KEM (1.24) -> classical interim.
        a = evaluate_remediation("ECDH-P256", [{"name": "go", "version": "1.8.7"}])
        assert a.status == STATUS_PREREQUISITE
        assert "sntrup761" not in a.note

    def test_rsa1024_classically_broken_validated_keysize(self):
        # RSA-1024 is classically factorable -> bigger key now, no runtime gate.
        a = evaluate_remediation("RSA-1024", [{"name": "openssl", "version": "3.0.2"}])
        assert a.status == STATUS_VALIDATED
        assert "RSA-3072+" in a.note

    def test_rsa2048_is_pq_prerequisite(self):
        # RSA-2048 is classically OK but quantum-vulnerable -> ML-DSA (PQ), with a
        # classical interim; OpenSSL 3.0.2 lacks PQ -> prerequisite.
        a = evaluate_remediation("RSA-2048", [{"name": "openssl", "version": "3.0.2"}])
        assert a.status == STATUS_PREREQUISITE
        assert "RSA-3072+" in a.note and "no post-quantum resistance" in a.note

    def test_plaintext_protocol_validated_secure_variant(self):
        a = evaluate_remediation("Telnet", [{"name": "openssl", "version": "3.0.2"}], kb_type="protocol")
        assert a.status == STATUS_VALIDATED
        assert "SSH" in a.note
        assert "library-version limitation" in a.note


class TestSerialization:
    def test_to_dict(self):
        # A genuine prerequisite (ML-KEM needs OpenSSL 3.5, detected 3.0.2).
        a = evaluate_remediation("ECDH-P256", [{"name": "openssl", "version": "3.0.2"}])
        d = a.to_dict()
        assert d["status"] == STATUS_PREREQUISITE
        assert d["recommended_feature"] == "PQ-KEM-hybrid"
        assert d["runtime"] == "openssl"


class TestExpandedLibraryRemediation:
    def test_weak_cipher_on_go_service_validated(self):
        # CockroachDB (Go) with a weak symmetric cipher -> AES-GCM, supported by
        # any modern Go toolchain, no upgrade.
        a = evaluate_remediation("RC4", [{"name": "go", "version": "1.21.3"}], kb_type="symmetric")
        assert a.status == STATUS_VALIDATED
        assert "AES-256-GCM" in a.note

    def test_weak_hash_on_libgcrypt_prerequisite(self):
        # SHA-1 -> SHA-2; even old Libgcrypt 1.4 supports SHA-2, so validated.
        a = evaluate_remediation("SHA-1", [{"name": "libgcrypt", "version": "1.4.0"}])
        assert a.status == STATUS_VALIDATED

    def test_tls10_to_tls12_validated_on_gnutls35(self):
        # TLS 1.0 -> TLS 1.2; GnuTLS 3.5.0 already supports TLS 1.2 (since 2.12)
        # -> validated, no upgrade (disabling TLS 1.0 does not require TLS 1.3).
        a = evaluate_remediation("TLS 1.0", [{"name": "gnutls", "version": "3.5.0"}])
        assert a.status == STATUS_VALIDATED
        assert "TLS 1.2" in a.note
