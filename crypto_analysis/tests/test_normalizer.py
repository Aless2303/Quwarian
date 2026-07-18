"""Tests for crypto_analysis.normalizer — the core mapping engine.

Tests every normalize function against real-world data from scan_output_new.txt
and knowledge_base_0.json canonical names.
"""

import json
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from crypto_analysis.normalizer import (
    normalize_ssh_kex,
    normalize_ssh_host_key_algorithms,
    normalize_ssh_ciphers,
    normalize_ssh_macs,
    normalize_ssh_banner,
    normalize_tls_cipher,
    normalize_tls_version,
    normalize_cert_signature,
    normalize_cert_key,
    normalize_quic_versions,
    normalize_vpn_metadata,
    detect_plaintext_service,
    normalize_smb,
    _normalize_ike_transform,
    _normalize_ike_proposals,
)


# ── Helper: load all canonical names from knowledge_base_0.json ──

KB_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "knowledge_base_0.json"
)

def _load_kb_names():
    with open(KB_PATH, "r", encoding="utf-8") as f:
        kb = json.load(f)
    return {entry["name"] for entry in kb}


KB_NAMES = _load_kb_names()


def _assert_all_canonical(names, allow_unknown=False):
    """Assert every name in *names* exists in knowledge_base_0.json."""
    for name in names:
        if allow_unknown and name.startswith("_unknown"):
            continue
        assert name in KB_NAMES, f"'{name}' not in knowledge_base_0.json"


# ===================================================================
# SSH KEX tests
# ===================================================================

class TestNormalizeSshKex:
    """Test SSH KEX algorithm normalization."""

    def test_curve25519(self):
        result = normalize_ssh_kex(["curve25519-sha256@libssh.org"])
        assert "X25519" in result
        assert "SHA-256" in result
        _assert_all_canonical(result)

    def test_curve25519_standard(self):
        result = normalize_ssh_kex(["curve25519-sha256"])
        assert "X25519" in result
        assert "SHA-256" in result

    def test_ecdh_nistp256(self):
        result = normalize_ssh_kex(["ecdh-sha2-nistp256"])
        assert "ECDH-P256" in result
        assert "SHA-256" in result
        _assert_all_canonical(result)

    def test_ecdh_nistp384(self):
        result = normalize_ssh_kex(["ecdh-sha2-nistp384"])
        assert "ECDH-P384" in result
        assert "SHA-384" in result
        _assert_all_canonical(result)

    def test_ecdh_nistp521(self):
        result = normalize_ssh_kex(["ecdh-sha2-nistp521"])
        assert "ECDH-P521" in result
        assert "SHA-512" in result
        _assert_all_canonical(result)

    def test_dh_group1_sha1(self):
        result = normalize_ssh_kex(["diffie-hellman-group1-sha1"])
        assert "DH-1024" in result
        assert "SHA-1" in result
        _assert_all_canonical(result)

    def test_dh_group14_sha1(self):
        result = normalize_ssh_kex(["diffie-hellman-group14-sha1"])
        assert "DH-2048" in result
        assert "SHA-1" in result

    def test_dh_group14_sha256(self):
        result = normalize_ssh_kex(["diffie-hellman-group14-sha256"])
        assert "DH-2048" in result
        assert "SHA-256" in result

    def test_dh_group16_sha512(self):
        result = normalize_ssh_kex(["diffie-hellman-group16-sha512"])
        assert "DH-4096" in result
        assert "SHA-512" in result

    def test_dh_group_exchange_sha1(self):
        result = normalize_ssh_kex(["diffie-hellman-group-exchange-sha1"])
        assert "DH-2048" in result
        assert "SHA-1" in result

    def test_dh_group_exchange_sha256(self):
        result = normalize_ssh_kex(["diffie-hellman-group-exchange-sha256"])
        assert "DH-2048" in result
        assert "SHA-256" in result

    def test_full_kex_list_from_scan(self):
        """The exact KEX list from our real scan output."""
        kex_list = [
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group1-sha1",
        ]
        result = normalize_ssh_kex(kex_list)
        assert "X25519" in result
        assert "ECDH-P256" in result
        assert "ECDH-P384" in result
        assert "ECDH-P521" in result
        assert "DH-4096" in result
        assert "DH-2048" in result
        assert "DH-1024" in result
        assert "SHA-256" in result
        assert "SHA-384" in result
        assert "SHA-512" in result
        assert "SHA-1" in result
        _assert_all_canonical(result)
        # Verify deduplication
        assert len(result) == len(set(result))

    def test_sntrup761_is_compound_canonical(self):
        """sntrup761x25519 must emit the full compound canonical name, not just X25519."""
        result = normalize_ssh_kex(["sntrup761x25519-sha512@openssh.com"])
        assert "sntrup761x25519-sha512@openssh.com" in result
        # Must NOT silently drop the PQ component by reducing to plain X25519
        assert "X25519" not in result
        assert "SHA-512" not in result
        _assert_all_canonical(result)

    def test_mlkem768x25519_sha256(self):
        """mlkem768x25519-sha256@openssh.com (OpenSSH 9.9+) maps to X25519MLKEM768."""
        result = normalize_ssh_kex(["mlkem768x25519-sha256@openssh.com"])
        assert "X25519MLKEM768" in result
        _assert_all_canonical(result)

    def test_mlkem768x25519_no_hash_suffix(self):
        """mlkem768x25519@openssh.com (alternate form) maps to X25519MLKEM768."""
        result = normalize_ssh_kex(["mlkem768x25519@openssh.com"])
        assert "X25519MLKEM768" in result
        _assert_all_canonical(result)

    def test_pq_hybrid_mixed_with_classical(self):
        """PQ hybrid + classical KEX list deduplicates correctly."""
        result = normalize_ssh_kex([
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "diffie-hellman-group14-sha256",
        ])
        assert "sntrup761x25519-sha512@openssh.com" in result
        assert "X25519" in result
        assert "SHA-256" in result
        assert "DH-2048" in result
        assert len(result) == len(set(result)), "Duplicates found"

    def test_unknown_kex(self):
        result = normalize_ssh_kex(["some-exotic-kex@vendor.com"])
        assert any("_unknown_kex" in r for r in result)

    def test_empty_list(self):
        assert normalize_ssh_kex([]) == []


# ===================================================================
# SSH host key algorithm tests
# ===================================================================

class TestNormalizeSshHostKey:
    def test_ed25519(self):
        result = normalize_ssh_host_key_algorithms(["ssh-ed25519"])
        assert result == ["Ed25519"]
        _assert_all_canonical(result)

    def test_ssh_rsa(self):
        result = normalize_ssh_host_key_algorithms(["ssh-rsa"])
        assert result == ["ssh-rsa-sha1"]
        _assert_all_canonical(result)

    def test_rsa_sha2_256(self):
        result = normalize_ssh_host_key_algorithms(["rsa-sha2-256"])
        assert result == ["rsa-sha2-256"]
        _assert_all_canonical(result)

    def test_rsa_sha2_512(self):
        result = normalize_ssh_host_key_algorithms(["rsa-sha2-512"])
        assert result == ["rsa-sha2-512"]
        _assert_all_canonical(result)

    def test_ssh_dss(self):
        result = normalize_ssh_host_key_algorithms(["ssh-dss"])
        assert result == ["DSA-1024"]
        _assert_all_canonical(result)

    def test_ecdsa_variants(self):
        result = normalize_ssh_host_key_algorithms([
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ])
        assert "ECDSA-P256" in result
        assert "ECDSA-P384" in result
        assert "ECDSA-P521" in result
        _assert_all_canonical(result)

    def test_full_host_key_list_from_scan(self):
        """The exact host_key_algs from our real scan."""
        algs = [
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ssh-rsa",
        ]
        result = normalize_ssh_host_key_algorithms(algs)
        assert "Ed25519" in result
        assert "ECDSA-P256" in result
        assert "ECDSA-P384" in result
        assert "ECDSA-P521" in result
        assert "rsa-sha2-512" in result
        assert "rsa-sha2-256" in result
        assert "ssh-rsa-sha1" in result
        _assert_all_canonical(result)
        assert len(result) == len(set(result))

    def test_dss_only_host(self):
        """Host with only ssh-dss (e.g., 10.0.10.57)."""
        result = normalize_ssh_host_key_algorithms(["ssh-dss"])
        assert result == ["DSA-1024"]

    def test_unknown(self):
        result = normalize_ssh_host_key_algorithms(["sk-ssh-ed25519@example.com"])
        assert any("_unknown_hostkey" in r for r in result)


# ===================================================================
# SSH cipher tests
# ===================================================================

class TestNormalizeSshCiphers:
    def test_aes_ctr_variants(self):
        result = normalize_ssh_ciphers(["aes128-ctr", "aes192-ctr", "aes256-ctr"])
        assert "AES-128" in result
        assert "AES-192" in result
        assert "AES-256" in result
        assert "CTR" in result
        _assert_all_canonical(result)

    def test_aes_cbc_variants(self):
        result = normalize_ssh_ciphers(["aes128-cbc", "aes192-cbc", "aes256-cbc"])
        assert "AES-128" in result
        assert "AES-192" in result
        assert "AES-256" in result
        assert "CBC" in result
        _assert_all_canonical(result)

    def test_aes_gcm(self):
        result = normalize_ssh_ciphers([
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com",
        ])
        assert "AES-GCM-128" in result
        assert "AES-GCM-256" in result
        _assert_all_canonical(result)

    def test_3des_cbc(self):
        result = normalize_ssh_ciphers(["3des-cbc"])
        assert "3DES (Triple DES)" in result
        assert "CBC" in result
        _assert_all_canonical(result)

    def test_chacha20_poly1305(self):
        result = normalize_ssh_ciphers(["chacha20-poly1305@openssh.com"])
        assert "ChaCha20-Poly1305" in result
        _assert_all_canonical(result)

    def test_blowfish(self):
        result = normalize_ssh_ciphers(["blowfish-cbc"])
        assert "Blowfish" in result
        assert "CBC" in result

    def test_rc4(self):
        result = normalize_ssh_ciphers(["arcfour128"])
        assert "RC4" in result

    def test_full_cipher_list_from_scan(self):
        """Exact cipher list from real scan."""
        ciphers = [
            "aes128-ctr", "aes192-ctr", "aes256-ctr",
            "aes128-cbc", "aes192-cbc", "aes256-cbc",
            "3des-cbc",
            "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
        ]
        result = normalize_ssh_ciphers(ciphers)
        assert "AES-128" in result
        assert "AES-256" in result
        assert "3DES (Triple DES)" in result
        assert "AES-GCM-128" in result
        assert "AES-GCM-256" in result
        assert "CTR" in result
        assert "CBC" in result
        _assert_all_canonical(result)
        assert len(result) == len(set(result))

    def test_none_cipher(self):
        result = normalize_ssh_ciphers(["none"])
        assert "no_encryption" in result
        _assert_all_canonical(result)

    def test_empty(self):
        assert normalize_ssh_ciphers([]) == []


# ===================================================================
# SSH MAC tests
# ===================================================================

class TestNormalizeSshMacs:
    def test_hmac_sha2_256_etm(self):
        result = normalize_ssh_macs(["hmac-sha2-256-etm@openssh.com"])
        assert result == ["HMAC-SHA2-256-ETM"]
        _assert_all_canonical(result)

    def test_hmac_sha2_512_etm(self):
        result = normalize_ssh_macs(["hmac-sha2-512-etm@openssh.com"])
        assert result == ["HMAC-SHA2-512-ETM"]

    def test_hmac_sha1_etm(self):
        result = normalize_ssh_macs(["hmac-sha1-etm@openssh.com"])
        assert result == ["HMAC-SHA1-ETM"]

    def test_umac_variants(self):
        result = normalize_ssh_macs([
            "umac-64@openssh.com",
            "umac-128@openssh.com",
            "umac-64-etm@openssh.com",
            "umac-128-etm@openssh.com",
        ])
        assert "UMAC-64" in result
        assert "UMAC-128" in result
        assert "UMAC-64-ETM" in result
        assert "UMAC-128-ETM" in result
        _assert_all_canonical(result)

    def test_hmac_sha256(self):
        result = normalize_ssh_macs(["hmac-sha2-256"])
        assert result == ["HMAC-SHA256"]
        _assert_all_canonical(result)

    def test_hmac_md5(self):
        result = normalize_ssh_macs(["hmac-md5"])
        assert result == ["HMAC-MD5"]
        _assert_all_canonical(result)

    def test_hmac_sha1(self):
        result = normalize_ssh_macs(["hmac-sha1"])
        assert result == ["HMAC-SHA1"]

    def test_deduplication(self):
        result = normalize_ssh_macs(["hmac-sha1", "hmac-sha1-96"])
        assert result == ["HMAC-SHA1"]

    def test_none_mac(self):
        result = normalize_ssh_macs(["none"])
        assert result == ["no_encryption"]


# ===================================================================
# SSH banner tests
# ===================================================================

class TestNormalizeSshBanner:
    def test_openssh_v2(self):
        assert normalize_ssh_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13") == "SSHv2"

    def test_v1(self):
        assert normalize_ssh_banner("SSH-1.5-something") == "SSHv1"

    def test_v1_99_compat(self):
        assert normalize_ssh_banner("SSH-1.99-OpenSSH_4.3") == "SSHv2"

    def test_none(self):
        assert normalize_ssh_banner(None) is None

    def test_empty(self):
        assert normalize_ssh_banner("") is None

    def test_garbage(self):
        assert normalize_ssh_banner("HTTP/1.1 200 OK") is None


# ===================================================================
# TLS cipher tests
# ===================================================================

class TestNormalizeTlsCipher:
    def test_tls13_aes256_gcm(self):
        """Real data from scan: cipher=TLS_AES_256_GCM_SHA384"""
        result = normalize_tls_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3")
        assert "AES-GCM-256" in result
        assert "AES-256" in result
        assert "SHA-384" in result
        _assert_all_canonical(result)

    def test_tls13_aes128_gcm(self):
        """Real data from scan: cipher=TLS_AES_128_GCM_SHA256"""
        result = normalize_tls_cipher("TLS_AES_128_GCM_SHA256", "TLSv1.3")
        assert "AES-GCM-128" in result
        assert "AES-128" in result
        assert "SHA-256" in result
        _assert_all_canonical(result)

    def test_tls13_chacha20(self):
        result = normalize_tls_cipher("TLS_CHACHA20_POLY1305_SHA256", "TLSv1.3")
        assert "ChaCha20-Poly1305" in result
        assert "ChaCha20" in result
        assert "SHA-256" in result
        _assert_all_canonical(result)

    def test_tls13_aes128_ccm(self):
        result = normalize_tls_cipher("TLS_AES_128_CCM_SHA256", "TLSv1.3")
        assert "AES-CCM-128" in result
        assert "AES-128" in result
        assert "SHA-256" in result

    def test_tls12_ecdhe_rsa_aes256_gcm(self):
        """Real data from scan: cipher=ECDHE-RSA-AES256-GCM-SHA384"""
        result = normalize_tls_cipher("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2")
        assert "ECDH-P256" in result  # ECDHE default
        assert "RSA-Sign" in result
        assert "AES-GCM-256" in result
        assert "SHA-384" in result
        _assert_all_canonical(result)

    def test_tls12_ecdhe_ecdsa_aes128(self):
        result = normalize_tls_cipher("ECDHE-ECDSA-AES128-GCM-SHA256", "TLSv1.2")
        assert "ECDH-P256" in result
        assert "ECDSA-P256" in result
        assert "AES-GCM-128" in result
        assert "SHA-256" in result

    def test_tls12_dhe_rsa_aes256(self):
        result = normalize_tls_cipher("DHE-RSA-AES256-GCM-SHA384", "TLSv1.2")
        assert "DH-2048" in result
        assert "RSA-Sign" in result
        assert "AES-GCM-256" in result
        assert "SHA-384" in result

    def test_tls12_rsa_aes256_cbc(self):
        result = normalize_tls_cipher("AES256-SHA256", "TLSv1.2")
        assert "AES-256" in result
        assert "SHA-256" in result

    def test_tls12_3des(self):
        result = normalize_tls_cipher("DES-CBC3-SHA", "TLSv1.2")
        assert "3DES (Triple DES)" in result
        assert "SHA-1" in result

    def test_tls12_rc4(self):
        result = normalize_tls_cipher("RC4-SHA", "TLSv1.2")
        assert "RC4" in result
        assert "SHA-1" in result

    def test_tls12_null(self):
        result = normalize_tls_cipher("NULL-SHA256", "TLSv1.2")
        assert "no_encryption" in result

    def test_tls12_camellia(self):
        result = normalize_tls_cipher("ECDHE-RSA-CAMELLIA256-SHA384", "TLSv1.2")
        assert "Camellia-256" in result

    def test_tls12_chacha20(self):
        result = normalize_tls_cipher("ECDHE-RSA-CHACHA20-POLY1305", "TLSv1.2")
        assert "ChaCha20-Poly1305" in result

    def test_none_cipher(self):
        assert normalize_tls_cipher(None, None) == []

    def test_empty_cipher(self):
        assert normalize_tls_cipher("", None) == []

    def test_iana_style_tls12(self):
        """IANA-style TLS 1.2 cipher name with _WITH_."""
        result = normalize_tls_cipher(
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLSv1.2"
        )
        assert "ECDH-P256" in result
        assert "RSA-Sign" in result
        assert "AES-GCM-256" in result
        assert "SHA-384" in result


# ===================================================================
# TLS version tests
# ===================================================================

class TestNormalizeTlsVersion:
    def test_tls13(self):
        assert normalize_tls_version("TLSv1.3") == "TLSv1.3"

    def test_tls12(self):
        assert normalize_tls_version("TLSv1.2") == "TLSv1.2"

    def test_tls11(self):
        assert normalize_tls_version("TLSv1.1") == "TLSv1.1"

    def test_tls10(self):
        assert normalize_tls_version("TLSv1.0") == "TLSv1.0"

    def test_tls1_short(self):
        assert normalize_tls_version("TLSv1") == "TLSv1.0"

    def test_sslv3(self):
        assert normalize_tls_version("SSLv3") == "SSLv3"

    def test_sslv2(self):
        assert normalize_tls_version("SSLv2") == "SSLv2"

    def test_none(self):
        assert normalize_tls_version(None) is None

    def test_empty(self):
        assert normalize_tls_version("") is None

    def test_all_versions_in_kb(self):
        for v in ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3", "SSLv2"]:
            canonical = normalize_tls_version(v)
            assert canonical in KB_NAMES, f"{canonical} not in KB"


# ===================================================================
# Certificate tests
# ===================================================================

class TestNormalizeCertSignature:
    def test_sha1(self):
        """Real scan: sig=sha1"""
        assert normalize_cert_signature("sha1") == "SHA-1"

    def test_sha256(self):
        """Real scan: sig=sha256"""
        assert normalize_cert_signature("sha256") == "SHA-256"

    def test_sha384(self):
        assert normalize_cert_signature("sha384") == "SHA-384"

    def test_sha512(self):
        assert normalize_cert_signature("sha512") == "SHA-512"

    def test_md5(self):
        """Real scan: sig=md5 (10.2.40.21 port 10443)"""
        assert normalize_cert_signature("md5") == "MD5"

    def test_unknown(self):
        """Real scan: sig=unknown (10.2.40.21 port 11443 Ed448)"""
        result = normalize_cert_signature("unknown")
        assert result == "unknown"

    def test_sha256withrsaencryption(self):
        assert normalize_cert_signature("sha256WithRSAEncryption") == "SHA-256"

    def test_ecdsa_with_sha256(self):
        assert normalize_cert_signature("ecdsa-with-SHA256") == "SHA-256"

    def test_ed25519(self):
        assert normalize_cert_signature("Ed25519") == "Ed25519"

    def test_ed448(self):
        assert normalize_cert_signature("Ed448") == "Ed448"

    def test_none(self):
        assert normalize_cert_signature(None) is None

    def test_all_in_kb(self):
        for sig in ["sha1", "sha256", "sha384", "sha512", "md5"]:
            canonical = normalize_cert_signature(sig)
            assert canonical in KB_NAMES, f"{canonical} not in KB"


class TestNormalizeCertKey:
    def test_rsa_2048(self):
        """Real scan: key=RSA bits=2048"""
        assert normalize_cert_key("RSA", 2048) == "RSA-2048"

    def test_rsa_3072(self):
        """Real scan: key=RSA bits=3072 (MSSQL cert)"""
        assert normalize_cert_key("RSA", 3072) == "RSA-3072"

    def test_rsa_4096(self):
        assert normalize_cert_key("RSA", 4096) == "RSA-4096"

    def test_rsa_1024(self):
        """Real scan: key=RSA bits=1024 (ord-legacy 443)"""
        assert normalize_cert_key("RSA", 1024) == "RSA-1024"

    def test_ec_256(self):
        """Real scan: key=EC bits=256"""
        assert normalize_cert_key("EC", 256) == "ECDSA-P256"

    def test_ec_384(self):
        assert normalize_cert_key("EC", 384) == "ECDSA-P384"

    def test_ec_521(self):
        assert normalize_cert_key("EC", 521) == "ECDSA-P521"

    def test_ed25519(self):
        assert normalize_cert_key("Ed25519", None) == "Ed25519"

    def test_ed448(self):
        """Real scan: key=Ed448 bits=None (10.2.40.21 port 11443)"""
        assert normalize_cert_key("Ed448", None) == "Ed448"

    def test_dsa(self):
        assert normalize_cert_key("DSA", 1024) == "DSA-1024"

    def test_none(self):
        assert normalize_cert_key(None, None) is None

    def test_all_in_kb(self):
        for key_type, bits, expected in [
            ("RSA", 2048, "RSA-2048"),
            ("RSA", 3072, "RSA-3072"),
            ("RSA", 4096, "RSA-4096"),
            ("RSA", 1024, "RSA-1024"),
            ("EC", 256, "ECDSA-P256"),
            ("EC", 384, "ECDSA-P384"),
            ("Ed25519", None, "Ed25519"),
            ("Ed448", None, "Ed448"),
        ]:
            result = normalize_cert_key(key_type, bits)
            assert result == expected
            assert result in KB_NAMES, f"{result} not in KB"


# ===================================================================
# QUIC version tests
# ===================================================================

class TestNormalizeQuicVersions:
    def test_quicv1(self):
        """Real scan: versions=['0x00000001', ...]"""
        result = normalize_quic_versions(["0x00000001"])
        assert result == ["QUICv1"]
        _assert_all_canonical(result)

    def test_quicv2(self):
        result = normalize_quic_versions(["0x6b3343cf"])
        assert result == ["QUICv2"]
        _assert_all_canonical(result)

    def test_draft_versions(self):
        """Real scan: 0x1afa6a0a, 0x3a2a2a5a — draft versions."""
        result = normalize_quic_versions(["0x1afa6a0a", "0x3a2a2a5a"])
        # 0x1afa6a0a starts with 0x1 → QUIC-draft
        assert "QUIC-draft" in result
        _assert_all_canonical(result, allow_unknown=True)

    def test_mixed_real_scan(self):
        """Real scan from 10.1.30.21: ['0x00000001', '0x6b3343cf', '0x1afa6a0a']"""
        result = normalize_quic_versions(["0x00000001", "0x6b3343cf", "0x1afa6a0a"])
        assert "QUICv1" in result
        assert "QUICv2" in result
        assert "QUIC-draft" in result

    def test_empty(self):
        assert normalize_quic_versions([]) == []


# ===================================================================
# VPN metadata tests
# ===================================================================

class TestNormalizeVpnMetadata:
    def test_ikev2(self):
        """Real scan: service=ike, metadata has ike_version=IKEv2"""
        metadata = {
            "initiator_spi": "146055a51ea56526",
            "responder_spi": "31cffef64c71b067",
            "ike_version": "IKEv2",
            "exchange_type": "IKE_SA_INIT",
            "flags": "response",
            "notifications": "notify:NO_PROPOSAL_CHOSEN",
        }
        result = normalize_vpn_metadata("ike", metadata)
        assert "IKEv2" in result
        _assert_all_canonical(result)

    def test_ike_natt(self):
        """Real scan: service=ike-natt, same metadata."""
        metadata = {"ike_version": "IKEv2", "exchange_type": "IKE_SA_INIT"}
        result = normalize_vpn_metadata("ike-natt", metadata)
        assert "IKEv2" in result

    def test_ikev1(self):
        metadata = {"ike_version": "IKEv1", "exchange_type": "IDENTITY_PROTECT"}
        result = normalize_vpn_metadata("ike", metadata)
        assert "IKEv1" in result

    def test_ikev1_aggressive(self):
        metadata = {"ike_version": "IKEv1", "exchange_type": "aggressive"}
        result = normalize_vpn_metadata("ike", metadata)
        assert "IKEv1" in result
        assert "IKEv1-aggressive" in result

    def test_wireguard(self):
        result = normalize_vpn_metadata("wireguard", {})
        assert "WireGuard" in result
        assert "ChaCha20-Poly1305" in result
        assert "X25519" in result
        assert "BLAKE2s" in result
        assert len(result) == 4

    def test_openvpn(self):
        result = normalize_vpn_metadata("openvpn", {})
        assert result == ["OpenVPN"]

    def test_none(self):
        assert normalize_vpn_metadata(None, None) == []


# ===================================================================
# Plaintext detection tests
# ===================================================================

class TestDetectPlaintextService:
    def test_redis_plaintext(self):
        """Real scan: 10.1.30.162 6379/redis -> error=plaintext_detected"""
        result = detect_plaintext_service("redis", "plaintext_detected")
        assert result == "no_encryption"

    def test_mongodb_plaintext(self):
        """Real scan: 10.3.50.8 27017/mongodb -> error=plaintext_no_response"""
        result = detect_plaintext_service("mongodb", "plaintext_no_response")
        assert result == "no_encryption"

    def test_mqtt_without_tls(self):
        """Real scan: 10.3.50.153 1883/mqtt -> connack=0 (no TLS)"""
        result = detect_plaintext_service("mqtt", None, tls_version=None, cipher_name=None)
        assert result == "no_encryption"

    def test_mqtt_with_tls(self):
        """Real scan: 10.2.40.204 8883/mqtts -> tls=TLSv1.3"""
        result = detect_plaintext_service("mqtts", None, tls_version="TLSv1.3", cipher_name="TLS_AES_256_GCM_SHA384")
        assert result is None

    def test_http_plaintext(self):
        result = detect_plaintext_service("http", None, tls_version=None)
        assert result == "HTTP-plaintext"

    def test_ftp_plaintext(self):
        result = detect_plaintext_service("ftp", None, tls_version=None)
        assert result == "FTP-plaintext"

    def test_telnet(self):
        result = detect_plaintext_service("telnet", None)
        assert result == "Telnet"

    def test_snmp_v1_plaintext(self):
        result = detect_plaintext_service("snmp", None, tls_version=None,
                                          metadata={"snmp_version": "v1"})
        assert result == "SNMPv1-plaintext"

    def test_snmp_v2c_plaintext(self):
        result = detect_plaintext_service("snmp", None, tls_version=None,
                                          metadata={"snmp_version": "v2c"})
        assert result == "SNMPv2c-plaintext"

    def test_snmp_v3_no_finding(self):
        """SNMPv3 has optional auth/encryption — no plaintext finding."""
        result = detect_plaintext_service("snmp", None, tls_version=None,
                                          metadata={"snmp_version": "v3"})
        assert result is None

    def test_snmp_no_version_info_fallback(self):
        """Unknown SNMP version falls back to generic no_encryption."""
        result = detect_plaintext_service("snmp", None, tls_version=None)
        assert result == "no_encryption"

    def test_snmp_no_version_empty_metadata_fallback(self):
        result = detect_plaintext_service("snmp", None, tls_version=None, metadata={})
        assert result == "no_encryption"

    def test_rdp_standard_security_finding(self):
        """RDP without TLS + rdp_security==standard → RDP-no-TLS."""
        result = detect_plaintext_service(
            "rdp", None, tls_version=None,
            metadata={"rdp_security": "standard"},
        )
        assert result == "RDP-no-TLS"

    def test_rdp_with_tls_no_finding(self):
        """RDP that successfully negotiated TLS → no plaintext finding."""
        result = detect_plaintext_service(
            "rdp", None, tls_version="TLSv1.2",
            metadata={"rdp_security": "tls"},
        )
        assert result is None

    def test_rdp_nla_no_finding(self):
        """RDP with NLA (requires_nla metadata, no standard security) → no finding."""
        result = detect_plaintext_service(
            "rdp", None, tls_version=None,
            metadata={"rdp_requires_nla": True},
        )
        assert result is None

    def test_supports_tls_false(self):
        result = detect_plaintext_service("mysql", None, supports_tls=False)
        assert result == "no_encryption"

    def test_mysql_err_packet_no_encryption(self):
        """MySQL ERR packet (host not allowed) → supports_tls=None → no_encryption.

        When MySQL responds with an ERR packet before TLS negotiation,
        we cannot verify encryption ⇒ report conservatively.
        """
        result = detect_plaintext_service(
            "mysql",
            "mysql_error:1130:Host '10.0.10.1' is not allowed to connect",
            supports_tls=None,
        )
        assert result == "no_encryption"

    def test_mysql_err_packet_supports_tls_false(self):
        """MySQL ERR + supports_tls=False should still report no_encryption."""
        result = detect_plaintext_service(
            "mysql",
            "mysql_error:1130:Host not allowed",
            supports_tls=False,
        )
        assert result == "no_encryption"

    def test_mysql_err_packet_with_tls_true_not_plaintext(self):
        """If somehow supports_tls=True alongside error, don't report plaintext."""
        result = detect_plaintext_service(
            "mysql",
            "mysql_error:1045:Access denied",
            supports_tls=True,
        )
        assert result is None

    def test_encrypted_service(self):
        result = detect_plaintext_service(
            "postgresql", None, supports_tls=True, tls_version="TLSv1.3"
        )
        assert result is None

    def test_all_plaintext_in_kb(self):
        for name in ["no_encryption", "HTTP-plaintext", "FTP-plaintext", "Telnet"]:
            assert name in KB_NAMES, f"{name} not in KB"


# ===================================================================
# SMB normalization tests
# ===================================================================

class TestNormalizeSmb:
    def test_smb1_enabled(self):
        names = normalize_smb(smb1_supported=True, signing_required=True, signing_enabled=True)
        assert "SMBv1" in names

    def test_signing_not_required(self):
        names = normalize_smb(smb1_supported=False, signing_required=False, signing_enabled=True)
        assert "SMB-no-signing" in names

    def test_smb1_and_no_signing_both_reported(self):
        names = normalize_smb(smb1_supported=True, signing_required=False, signing_enabled=True)
        assert "SMBv1" in names
        assert "SMB-no-signing" in names

    def test_secure_smb_no_findings(self):
        """SMBv2+ with signing required → no findings."""
        names = normalize_smb(smb1_supported=False, signing_required=True, signing_enabled=True)
        assert names == []

    def test_smb_findings_in_kb(self):
        """All SMB canonical names must exist in the active knowledge base."""
        import json, os
        kb_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "knowledge_base_6.json"
        )
        kb_names = {e["name"] for e in json.load(open(kb_path))}
        for name in ["SMBv1", "SMB-no-signing"]:
            assert name in kb_names, f"{name} missing from knowledge_base_6.json"

    def test_new_kb_entries_in_kb3(self):
        """RDP-no-TLS, SNMPv1-plaintext, SNMPv2c-plaintext must be in the KB."""
        import json, os
        kb_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "knowledge_base_6.json"
        )
        kb_names = {e["name"] for e in json.load(open(kb_path))}
        for name in ["RDP-no-TLS", "SNMPv1-plaintext", "SNMPv2c-plaintext"]:
            assert name in kb_names, f"{name} missing from knowledge_base_6.json"


# ===================================================================
# IKE transform normalization tests
# ===================================================================

class TestNormalizeIkeTransform:
    """Test _normalize_ike_transform for individual IKE transforms."""

    # ENCR transforms
    def test_aes_cbc_256(self):
        assert _normalize_ike_transform("ENCR:AES-CBC(256)") == "AES-256"

    def test_aes_cbc_128(self):
        assert _normalize_ike_transform("ENCR:AES-CBC(128)") == "AES-128"

    def test_aes_gcm_16_256(self):
        assert _normalize_ike_transform("ENCR:AES-GCM-16(256)") == "AES-256"

    def test_aes_gcm_8_128(self):
        assert _normalize_ike_transform("ENCR:AES-GCM-8(128)") == "AES-128"

    def test_3des(self):
        assert _normalize_ike_transform("ENCR:3DES") == "3DES (Triple DES)"

    def test_des(self):
        assert _normalize_ike_transform("ENCR:DES") == "DES"

    def test_chacha20(self):
        assert _normalize_ike_transform("ENCR:CHACHA20-POLY1305") == "ChaCha20"

    def test_camellia_256(self):
        assert _normalize_ike_transform("ENCR:CAMELLIA-CBC(256)") == "Camellia-256"

    def test_camellia_128(self):
        assert _normalize_ike_transform("ENCR:CAMELLIA-CBC(128)") == "Camellia-128"

    def test_null_cipher(self):
        assert _normalize_ike_transform("ENCR:NULL") == "NULL-cipher"

    def test_blowfish(self):
        assert _normalize_ike_transform("ENCR:BLOWFISH") == "Blowfish"

    def test_rc5(self):
        assert _normalize_ike_transform("ENCR:RC5") == "RC5"

    def test_idea(self):
        assert _normalize_ike_transform("ENCR:IDEA") == "IDEA"

    # PRF transforms
    def test_prf_sha256(self):
        assert _normalize_ike_transform("PRF:PRF-HMAC-SHA2-256") == "SHA-256"

    def test_prf_sha384(self):
        assert _normalize_ike_transform("PRF:PRF-HMAC-SHA2-384") == "SHA-384"

    def test_prf_sha512(self):
        assert _normalize_ike_transform("PRF:PRF-HMAC-SHA2-512") == "SHA-512"

    def test_prf_sha1(self):
        assert _normalize_ike_transform("PRF:PRF-HMAC-SHA1") == "SHA-1"

    def test_prf_md5(self):
        assert _normalize_ike_transform("PRF:PRF-HMAC-MD5") == "MD5"

    # INTEG transforms
    def test_integ_sha256_128(self):
        assert _normalize_ike_transform("INTEG:HMAC-SHA2-256-128") == "SHA-256"

    def test_integ_sha1_96(self):
        assert _normalize_ike_transform("INTEG:HMAC-SHA1-96") == "SHA-1"

    def test_integ_md5_96(self):
        assert _normalize_ike_transform("INTEG:HMAC-MD5-96") == "MD5"

    def test_integ_none(self):
        """INTEG:NONE for AEAD ciphers should return None (skip)."""
        assert _normalize_ike_transform("INTEG:NONE") is None

    # DH transforms
    def test_dh_modp2048(self):
        assert _normalize_ike_transform("DH:MODP2048") == "DH-2048"

    def test_dh_modp1024(self):
        assert _normalize_ike_transform("DH:MODP1024") == "DH-1024"

    def test_dh_modp768(self):
        assert _normalize_ike_transform("DH:MODP768") == "DH-768"

    def test_dh_ecp256(self):
        assert _normalize_ike_transform("DH:ECP256") == "ECDH-P256"

    def test_dh_ecp384(self):
        assert _normalize_ike_transform("DH:ECP384") == "ECDH-P384"

    def test_dh_curve25519(self):
        assert _normalize_ike_transform("DH:CURVE25519") == "ECDH-Curve25519"

    def test_dh_curve448(self):
        assert _normalize_ike_transform("DH:CURVE448") == "X448"

    # Edge cases
    def test_no_colon(self):
        assert _normalize_ike_transform("garbage") is None

    def test_unknown_type(self):
        assert _normalize_ike_transform("UNKNOWN:foo") is None

    def test_unknown_name(self):
        assert _normalize_ike_transform("ENCR:UNKNOWN_CIPHER") is None


class TestNormalizeIkeProposals:
    """Test _normalize_ike_proposals for full proposal strings."""

    def test_single_suite(self):
        proposals = "ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048"
        result = _normalize_ike_proposals(proposals)
        assert "AES-256" in result
        assert "SHA-256" in result
        assert "DH-2048" in result
        # SHA-256 appears as both PRF and INTEG but should be deduplicated
        assert result.count("SHA-256") == 1

    def test_multi_suite(self):
        proposals = (
            "ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048;"
            "ENCR:3DES,PRF:PRF-HMAC-MD5,INTEG:HMAC-MD5-96,DH:MODP768"
        )
        result = _normalize_ike_proposals(proposals)
        assert "AES-256" in result
        assert "3DES (Triple DES)" in result
        assert "DH-2048" in result
        assert "DH-768" in result
        assert "MD5" in result

    def test_gcm_suite_skips_none_integ(self):
        proposals = "ENCR:AES-GCM-16(256),PRF:PRF-HMAC-SHA2-512,INTEG:NONE,DH:ECP256"
        result = _normalize_ike_proposals(proposals)
        assert "AES-256" in result
        assert "SHA-512" in result
        assert "ECDH-P256" in result
        # INTEG:NONE should not appear
        assert all("NONE" not in r for r in result)

    def test_empty_string(self):
        assert _normalize_ike_proposals("") == []


class TestNormalizeVpnMetadataWithProposals:
    """Test normalize_vpn_metadata with actual proposal data (new mega-proposal)."""

    def test_ike_with_proposals(self):
        metadata = {
            "ike_version": "IKEv2",
            "exchange_type": "IKE_SA_INIT",
            "flags": "response",
            "proposals": "ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048",
        }
        result = normalize_vpn_metadata("ike", metadata)
        assert "IKEv2" in result
        assert "AES-256" in result
        assert "SHA-256" in result
        assert "DH-2048" in result

    def test_ike_natt_with_proposals(self):
        metadata = {
            "ike_version": "IKEv2",
            "exchange_type": "IKE_SA_INIT",
            "proposals": "ENCR:AES-GCM-16(256),PRF:PRF-HMAC-SHA2-512,INTEG:NONE,DH:ECP256",
        }
        result = normalize_vpn_metadata("ike-natt", metadata)
        assert "IKEv2" in result
        assert "AES-256" in result
        assert "ECDH-P256" in result

    def test_ike_multi_suite_proposals(self):
        metadata = {
            "ike_version": "IKEv2",
            "proposals": (
                "ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048;"
                "ENCR:AES-CBC(128),PRF:PRF-HMAC-SHA1,INTEG:HMAC-SHA1-96,DH:MODP1024"
            ),
            "accepted_suite_count": "2",
        }
        result = normalize_vpn_metadata("ike", metadata)
        assert "IKEv2" in result
        assert "AES-256" in result
        assert "AES-128" in result
        assert "DH-2048" in result
        assert "DH-1024" in result
        assert "SHA-1" in result

    def test_ike_without_proposals_only_version(self):
        """Backward compat: old scan data with only ike_version, no proposals."""
        metadata = {
            "ike_version": "IKEv2",
            "exchange_type": "IKE_SA_INIT",
            "notifications": "notify:NO_PROPOSAL_CHOSEN",
        }
        result = normalize_vpn_metadata("ike", metadata)
        assert result == ["IKEv2"]

    def test_ike_3des_md5_weak(self):
        metadata = {
            "ike_version": "IKEv2",
            "proposals": "ENCR:3DES,PRF:PRF-HMAC-MD5,INTEG:HMAC-MD5-96,DH:MODP768",
        }
        result = normalize_vpn_metadata("ike", metadata)
        assert "3DES (Triple DES)" in result
        assert "MD5" in result
        assert "DH-768" in result
