"""Tests for the deterministic capability checker (host_inspection.capability)."""
from __future__ import annotations

import pytest

from host_inspection.capability import (
    CapabilityVerdict,
    build_sequenced_remediation,
    check_support,
    load_capability_matrix,
    parse_version,
)


# ── Version parsing ────────────────────────────────────────────────────────

class TestParseVersion:
    def test_openssl_with_letter(self):
        assert parse_version("openssl", "1.1.1w") == (1, 1, 1, 23)

    def test_openssl_without_letter(self):
        assert parse_version("openssl", "1.1.1") == (1, 1, 1, 0)

    def test_openssl_letter_greater_than_none(self):
        assert parse_version("openssl", "1.1.1w") > parse_version("openssl", "1.1.1")

    def test_openssl_three_x(self):
        assert parse_version("openssl", "3.0.2") == (3, 0, 2, 0)

    def test_openssh_with_portable_suffix(self):
        assert parse_version("openssh", "8.9p1") == (8, 9)

    def test_openssh_plain(self):
        assert parse_version("openssh", "7.2") == (7, 2)

    def test_jdk_legacy_scheme(self):
        # "1.8.0_292" -> major 8
        assert parse_version("jdk", "1.8.0_292") == (8,)

    def test_jdk_modern_scheme(self):
        assert parse_version("jdk", "17.0.1") == (17,)

    def test_jdk_bare_major(self):
        assert parse_version("jdk", "11") == (11,)

    def test_generic(self):
        assert parse_version("generic", "3.6.5") == (3, 6, 5)

    def test_empty_returns_none(self):
        assert parse_version("openssl", "") is None

    def test_unparseable_returns_none(self):
        assert parse_version("openssh", "not-a-version") is None


# ── check_support: supported ───────────────────────────────────────────────

class TestSupported:
    def test_openssl_111_supports_tls13(self):
        v = check_support("openssl", "1.1.1w", "TLS1.3")
        assert v.status == "supported"
        assert v.min_version == "1.1.1"

    def test_openssh_90_supports_pq_hybrid(self):
        v = check_support("openssh", "9.0p1", "sntrup761x25519-sha512")
        assert v.status == "supported"

    def test_jdk17_supports_sha3(self):
        v = check_support("jdk", "17.0.1", "SHA3")
        assert v.status == "supported"

    def test_exact_minimum_is_supported(self):
        v = check_support("openssl", "1.1.1", "TLS1.3")
        assert v.status == "supported"


# ── check_support: unsupported ─────────────────────────────────────────────

class TestUnsupported:
    def test_openssl_102_no_tls13(self):
        v = check_support("openssl", "1.0.2k", "TLS1.3")
        assert v.status == "unsupported"
        assert v.min_version == "1.1.1"
        assert "does NOT support" in v.reason

    def test_jdk8_no_sha3(self):
        # The headline example: Java 8 cannot do SHA-3.
        v = check_support("jdk", "1.8.0_292", "SHA3")
        assert v.status == "unsupported"
        assert v.min_version == "9"

    def test_openssh_old_no_pq_hybrid(self):
        v = check_support("openssh", "7.4", "sntrup761x25519-sha512")
        assert v.status == "unsupported"


# ── check_support: unknown ─────────────────────────────────────────────────

class TestUnknown:
    def test_unknown_runtime(self):
        v = check_support("mysterylib", "1.0", "TLS1.3")
        assert v.status == "unknown"

    def test_unknown_feature(self):
        v = check_support("openssl", "1.1.1", "QUANTUM-MAGIC")
        assert v.status == "unknown"

    def test_unparseable_version(self):
        v = check_support("openssl", "weird", "TLS1.3")
        assert v.status == "unknown"

    def test_missing_version(self):
        v = check_support("openssl", None, "TLS1.3")
        assert v.status == "unknown"


# ── Alias resolution ───────────────────────────────────────────────────────

class TestAliases:
    def test_sha3_512_alias(self):
        v = check_support("jdk", "1.8.0_292", "SHA3-512")
        assert v.feature == "SHA3"
        assert v.status == "unsupported"

    def test_tlsv13_alias(self):
        v = check_support("openssl", "1.0.2k", "TLSv1.3")
        assert v.feature == "TLS1.3"
        assert v.status == "unsupported"


# ── Sequenced remediation text ─────────────────────────────────────────────

class TestSequencedRemediation:
    def test_supported_is_validated(self):
        v = check_support("openssl", "3.0.2", "TLS1.3")
        text = build_sequenced_remediation(v, "Enable TLS 1.3 and disable TLS 1.0.")
        assert "[Validated on host]" in text
        assert "Enable TLS 1.3" in text

    def test_unsupported_is_sequenced(self):
        v = check_support("jdk", "1.8.0_292", "SHA3-512")
        text = build_sequenced_remediation(v, "Switch signatures to SHA3-512.")
        assert "[Prerequisite required]" in text
        assert "Step 1" in text and "Step 2" in text
        assert "upgrade Java (JDK)" in text
        assert "Switch signatures to SHA3-512." in text

    def test_unknown_is_not_validated(self):
        v = check_support("mysterylib", "1.0", "TLS1.3")
        text = build_sequenced_remediation(v, "Do the thing.")
        assert "[Not validated on host]" in text
        assert "Do the thing." in text


# ── Matrix integrity ───────────────────────────────────────────────────────

class TestMatrixIntegrity:
    def test_matrix_loads(self):
        matrix = load_capability_matrix()
        assert "runtimes" in matrix
        assert "openssl" in matrix["runtimes"]

    def test_every_feature_has_min_version_and_reference(self):
        matrix = load_capability_matrix()
        for rt_key, rt in matrix["runtimes"].items():
            for feat_key, feat in rt["features"].items():
                assert "min_version" in feat, f"{rt_key}/{feat_key} missing min_version"
                assert feat.get("reference"), f"{rt_key}/{feat_key} missing reference"

    def test_verdict_is_frozen_dataclass(self):
        v = check_support("openssl", "1.1.1", "TLS1.3")
        assert isinstance(v, CapabilityVerdict)
        with pytest.raises(Exception):
            v.status = "mutated"  # type: ignore[misc]


class TestExpandedRuntimes:
    """Coverage for the additional crypto libraries and runtime aliases."""

    def test_go_tls13_unsupported_on_old_toolchain(self):
        v = check_support("go", "1.11", "TLS1.3")
        assert v.status == "unsupported" and v.min_version == "1.12"

    def test_go_tls13_supported_on_modern_toolchain(self):
        assert check_support("go", "1.21.3", "TLS1.3").status == "supported"

    def test_golang_alias_resolves_to_go(self):
        assert check_support("golang", "1.21", "TLS1.3").status == "supported"

    def test_libressl_alias_resolves_to_openssl(self):
        assert check_support("libressl", "3.0.2", "AES-GCM").status == "supported"

    def test_gpg_alias_resolves_to_libgcrypt(self):
        # SHA-3 needs Libgcrypt >= 1.7.
        assert check_support("gpg", "1.6.0", "SHA3").status == "unsupported"
        assert check_support("gpg", "1.9.4", "SHA3").status == "supported"

    def test_botan_tls13(self):
        assert check_support("botan", "2.19.3", "TLS1.3").status == "unsupported"
        assert check_support("botan", "3.2.0", "TLS1.3").status == "supported"

    def test_nss_tls13(self):
        assert check_support("nss", "3.36", "TLS1.3").status == "unsupported"
        assert check_support("nss", "3.39", "TLS1.3").status == "supported"

    def test_mbedtls_chacha(self):
        assert check_support("mbedtls", "2.10.0", "ChaCha20-Poly1305").status == "unsupported"
        assert check_support("mbedtls", "2.12.0", "ChaCha20-Poly1305").status == "supported"

    def test_libssh_curve25519(self):
        assert check_support("libssh", "0.6.0", "curve25519-sha256").status == "unsupported"
        assert check_support("libssh", "0.9.6", "curve25519-sha256").status == "supported"
