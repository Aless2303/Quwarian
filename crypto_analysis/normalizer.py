"""Normalizer: maps proprietary/raw crypto strings to canonical names.

The canonical names **must** match the ``nume`` field in
``knowledge_base_0.json`` so that downstream lookup works perfectly.

Design principles:
* Pure functions — no DB/IO, easy to test in isolation.
* Every mapping table is a plain dict (raw_string → canonical_name).
* Unknown strings are returned as-is with a ``_unknown`` prefix so nothing
  is silently dropped.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# SSH KEX algorithm → list of canonical names
# Each KEX string decomposes into a key-exchange primitive + hash.
# ---------------------------------------------------------------------------

# Map: ssh_kex_string → [(canonical_kex_name, canonical_hash_name), ...]
SSH_KEX_MAP: Dict[str, List[Tuple[str, Optional[str]]]] = {
    # Curve25519 variants
    "curve25519-sha256":                [("X25519", "SHA-256")],
    "curve25519-sha256@libssh.org":     [("X25519", "SHA-256")],
    # NIST ECDH curves
    "ecdh-sha2-nistp256":               [("ECDH-P256", "SHA-256")],
    "ecdh-sha2-nistp384":               [("ECDH-P384", "SHA-384")],
    "ecdh-sha2-nistp521":               [("ECDH-P521", "SHA-512")],
    # Classic DH groups — group number → key size
    "diffie-hellman-group1-sha1":       [("DH-1024", "SHA-1")],
    "diffie-hellman-group14-sha1":      [("DH-2048", "SHA-1")],
    "diffie-hellman-group14-sha256":    [("DH-2048", "SHA-256")],
    "diffie-hellman-group16-sha512":    [("DH-4096", "SHA-512")],
    "diffie-hellman-group18-sha512":    [("DH-4096", "SHA-512")],  # 8192-bit; map to DH-4096 (KB max)
    # DH group-exchange (custom params, size unknown at scan time)
    "diffie-hellman-group-exchange-sha1":   [("DH-2048", "SHA-1")],
    "diffie-hellman-group-exchange-sha256": [("DH-2048", "SHA-256")],
    # Curve448
    "curve448-sha512":                  [("X448", "SHA-512")],
    # Post-quantum hybrid KEX — emitted as a single compound canonical name
    # that matches the KB entry directly (KB has "sntrup761x25519-sha512@openssh.com").
    # Do NOT split into components: the finding should reflect the hybrid nature.
    "sntrup761x25519-sha512@openssh.com": [("sntrup761x25519-sha512@openssh.com", None)],
    # ML-KEM hybrid (OpenSSH 9.9+, RFC 9180 / NIST FIPS 203)
    "mlkem768x25519-sha256@openssh.com":  [("X25519MLKEM768", None)],
    "mlkem768x25519@openssh.com":         [("X25519MLKEM768", None)],
}

# ---------------------------------------------------------------------------
# SSH host key algorithm → canonical signature scheme name
# ---------------------------------------------------------------------------

SSH_HOST_KEY_MAP: Dict[str, str] = {
    "ssh-ed25519":              "Ed25519",
    "ssh-ed448":                "Ed448",
    "ssh-ed25519-cert-v01@openssh.com": "Ed25519",
    "ssh-rsa":                  "ssh-rsa-sha1",
    "rsa-sha2-256":             "rsa-sha2-256",
    "rsa-sha2-512":             "rsa-sha2-512",
    "ssh-dss":                  "DSA-1024",
    "ecdsa-sha2-nistp256":      "ECDSA-P256",
    "ecdsa-sha2-nistp384":      "ECDSA-P384",
    "ecdsa-sha2-nistp521":      "ECDSA-P521",
    # Certificate variants
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": "ECDSA-P256",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": "ECDSA-P384",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": "ECDSA-P521",
    "rsa-sha2-256-cert-v01@openssh.com":        "rsa-sha2-256",
    "rsa-sha2-512-cert-v01@openssh.com":        "rsa-sha2-512",
    "ssh-rsa-cert-v01@openssh.com":             "ssh-rsa-sha1",
    "ssh-dss-cert-v01@openssh.com":             "DSA-1024",
}

# ---------------------------------------------------------------------------
# SSH cipher → (canonical_cipher, canonical_mode)
# ---------------------------------------------------------------------------

SSH_CIPHER_MAP: Dict[str, Tuple[str, Optional[str]]] = {
    # AES-CTR
    "aes128-ctr":               ("AES-128", "CTR"),
    "aes192-ctr":               ("AES-192", "CTR"),
    "aes256-ctr":               ("AES-256", "CTR"),
    # AES-CBC
    "aes128-cbc":               ("AES-128", "CBC"),
    "aes192-cbc":               ("AES-192", "CBC"),
    "aes256-cbc":               ("AES-256", "CBC"),
    # AES-GCM (AEAD — mode is embedded in the AEAD name)
    "aes128-gcm@openssh.com":   ("AES-GCM-128", None),
    "aes256-gcm@openssh.com":   ("AES-GCM-256", None),
    # 3DES
    "3des-cbc":                 ("3DES (Triple DES)", "CBC"),
    # ChaCha20-Poly1305 (AEAD)
    "chacha20-poly1305@openssh.com": ("ChaCha20-Poly1305", None),
    # Blowfish
    "blowfish-cbc":             ("Blowfish", "CBC"),
    "blowfish-ctr":             ("Blowfish", "CTR"),
    # CAST-128
    "cast128-cbc":              ("CAST-128", "CBC"),
    "cast128-ctr":              ("CAST-128", "CTR"),
    # RC4 / Arcfour
    "arcfour":                  ("RC4", None),
    "arcfour128":               ("RC4", None),
    "arcfour256":               ("RC4", None),
    # IDEA
    "idea-cbc":                 ("IDEA", "CBC"),
    # SEED
    "seed-cbc@ssh.com":         ("SEED-128", "CBC"),
    # Camellia
    "camellia128-cbc":          ("Camellia-128", "CBC"),
    "camellia192-cbc":          ("Camellia-192", "CBC"),
    "camellia256-cbc":          ("Camellia-256", "CBC"),
    "camellia128-ctr":          ("Camellia-128", "CTR"),
    "camellia192-ctr":          ("Camellia-192", "CTR"),
    "camellia256-ctr":          ("Camellia-256", "CTR"),
    # DES (very legacy)
    "des-cbc":                  ("DES", "CBC"),
    # Twofish
    "twofish128-cbc":           ("Twofish", "CBC"),
    "twofish192-cbc":           ("Twofish", "CBC"),
    "twofish256-cbc":           ("Twofish", "CBC"),
    "twofish128-ctr":           ("Twofish", "CTR"),
    "twofish256-ctr":           ("Twofish", "CTR"),
    # none (no encryption — critical)
    "none":                     ("no_encryption", None),
}

# ---------------------------------------------------------------------------
# SSH MAC → canonical name
# These map directly to knowledge_base_0.json names.
# ---------------------------------------------------------------------------

SSH_MAC_MAP: Dict[str, str] = {
    # ETM (Encrypt-then-MAC) variants
    "hmac-sha2-256-etm@openssh.com":    "HMAC-SHA2-256-ETM",
    "hmac-sha2-512-etm@openssh.com":    "HMAC-SHA2-512-ETM",
    "hmac-sha1-etm@openssh.com":        "HMAC-SHA1-ETM",
    "umac-64-etm@openssh.com":          "UMAC-64-ETM",
    "umac-128-etm@openssh.com":         "UMAC-128-ETM",
    # Standard (Encrypt-and-MAC)
    "hmac-sha2-256":                     "HMAC-SHA256",
    "hmac-sha2-512":                     "HMAC-SHA512",
    "hmac-sha1":                         "HMAC-SHA1",
    "hmac-sha1-96":                      "HMAC-SHA1",
    "umac-64@openssh.com":               "UMAC-64",
    "umac-128@openssh.com":              "UMAC-128",
    # Legacy
    "hmac-md5":                          "HMAC-MD5",
    "hmac-md5-96":                       "HMAC-MD5",
    "hmac-ripemd160":                    "RIPEMD-160",
    "hmac-ripemd160@openssh.com":        "RIPEMD-160",
    # none
    "none":                              "no_encryption",
}

# ---------------------------------------------------------------------------
# TLS cipher suite → list of (canonical_name, ...)
# Supports both OpenSSL names (TLS 1.2) and IANA names (TLS 1.3).
#
# Strategy: We parse the cipher suite string into components rather than
# maintaining a massive table.  The static map handles common cases and
# the parser handles the rest.
# ---------------------------------------------------------------------------

# TLS 1.3 cipher suites (IANA names — fixed set)
TLS13_CIPHER_MAP: Dict[str, List[str]] = {
    "TLS_AES_128_GCM_SHA256":          ["AES-GCM-128", "AES-128", "SHA-256"],
    "TLS_AES_256_GCM_SHA384":          ["AES-GCM-256", "AES-256", "SHA-384"],
    "TLS_CHACHA20_POLY1305_SHA256":    ["ChaCha20-Poly1305", "ChaCha20", "SHA-256"],
    "TLS_AES_128_CCM_SHA256":          ["AES-CCM-128", "AES-128", "SHA-256"],
    "TLS_AES_128_CCM_8_SHA256":        ["AES-CCM-128", "AES-128", "SHA-256"],
    "TLS_SM4_GCM_SM3":                 ["SM4", "SM3"],
    "TLS_SM4_CCM_SM3":                 ["SM4", "SM3"],
}

# Map OpenSSL short-name fragments to canonical names (for TLS 1.2 parsing)
_TLS_KEX_FRAGMENTS: Dict[str, str] = {
    "ECDHE":    "ECDH-P256",  # curve unknown, default P256; cert may override
    "ECDH":     "ECDH-P256",
    "DHE":      "DH-2048",    # size unknown from cipher name; cert may refine
    "DH":       "DH-2048",
    "RSA":      "RSA-2048",   # key size from cert
    "PSK":      "no_encryption",  # pre-shared key, no asymmetric
    "SRP":      "no_encryption",
    "NULL":     "no_encryption",
}

_TLS_AUTH_FRAGMENTS: Dict[str, str] = {
    "RSA":      "RSA-Sign",
    "ECDSA":    "ECDSA-P256",
    "DSS":      "DSS-Sign",
    "PSK":      "no_encryption",
    "NULL":     "no_encryption",
    "ANON":     "no_encryption",
    "aNULL":    "no_encryption",
}

_TLS_CIPHER_FRAGMENTS: Dict[str, Tuple[str, Optional[str]]] = {
    # AES-GCM (IANA-style with hyphenated "256-GCM" / "128-GCM")
    "AES-256-GCM":      ("AES-GCM-256", "AES-256"),
    "AES-128-GCM":      ("AES-GCM-128", "AES-128"),
    # AES-GCM (OpenSSL-style with concatenated "AES256-GCM" / "AES128-GCM")
    "AES256-GCM":       ("AES-GCM-256", "AES-256"),
    "AES128-GCM":       ("AES-GCM-128", "AES-128"),
    # AES-CCM (IANA-style)
    "AES-256-CCM":      ("AES-CCM-256", "AES-256"),
    "AES-128-CCM":      ("AES-CCM-128", "AES-128"),
    # AES-CCM (OpenSSL-style)
    "AES256-CCM":       ("AES-CCM-256", "AES-256"),
    "AES128-CCM":       ("AES-CCM-128", "AES-128"),
    # AES-CBC
    "AES256":           ("AES-256", None),
    "AES128":           ("AES-128", None),
    "AES":              ("AES-128", None),
    # ChaCha20
    "CHACHA20-POLY1305": ("ChaCha20-Poly1305", "ChaCha20"),
    # 3DES
    "3DES":             ("3DES (Triple DES)", None),
    "DES-CBC3":         ("3DES (Triple DES)", None),
    "DES-CBC":          ("DES", None),
    # Camellia
    "CAMELLIA256":      ("Camellia-256", None),
    "CAMELLIA128":      ("Camellia-128", None),
    # SEED
    "SEED":             ("SEED-128", None),
    # ARIA
    "ARIA256-GCM":      ("ARIA-256", None),
    "ARIA128-GCM":      ("ARIA-128", None),
    "ARIA256":          ("ARIA-256", None),
    "ARIA128":          ("ARIA-128", None),
    # RC4
    "RC4":              ("RC4", None),
    # IDEA
    "IDEA":             ("IDEA", None),
    # NULL
    "NULL":             ("no_encryption", None),
    # SM4
    "SM4":              ("SM4", None),
}

_TLS_HASH_FRAGMENTS: Dict[str, str] = {
    "SHA384":   "SHA-384",
    "SHA256":   "SHA-256",
    "SHA":      "SHA-1",
    "SHA1":     "SHA-1",
    "MD5":      "MD5",
    "SM3":      "SM3",
}


# ---------------------------------------------------------------------------
# Certificate signature algorithm → canonical hash name
# ---------------------------------------------------------------------------

CERT_SIG_MAP: Dict[str, str] = {
    "md5":              "MD5",
    "md5withrsaencryption":     "MD5",
    "sha1":             "SHA-1",
    "sha1withrsaencryption":    "SHA-1",
    "sha224":           "SHA-224",
    "sha224withrsaencryption":  "SHA-224",
    "sha256":           "SHA-256",
    "sha256withrsaencryption":  "SHA-256",
    "sha384":           "SHA-384",
    "sha384withrsaencryption":  "SHA-384",
    "sha512":           "SHA-512",
    "sha512withrsaencryption":  "SHA-512",
    "ecdsa-with-sha256":        "SHA-256",
    "ecdsa-with-sha384":        "SHA-384",
    "ecdsa-with-sha512":        "SHA-512",
    "ed25519":                  "Ed25519",
    "ed448":                    "Ed448",
    "unknown":                  "unknown",
}

# ---------------------------------------------------------------------------
# Certificate public key type + bits → canonical name
# ---------------------------------------------------------------------------

CERT_KEY_TYPE_MAP: Dict[str, str] = {
    "rsa":      "RSA",
    "ec":       "EC",
    "dsa":      "DSA",
    "ed25519":  "Ed25519",
    "ed448":    "Ed448",
    "dh":       "DH",
}

# EC bits → curve name for ECDSA
EC_BITS_TO_CURVE: Dict[int, str] = {
    256:    "P256",
    384:    "P384",
    521:    "P521",
}

# ---------------------------------------------------------------------------
# QUIC version hex → canonical name
# ---------------------------------------------------------------------------

QUIC_VERSION_MAP: Dict[str, str] = {
    "0x00000001":   "QUICv1",
    "0x6b3343cf":   "QUICv2",
    # Draft versions — any hex starting with 0xff is a draft
}

# ---------------------------------------------------------------------------
# VPN / IKE metadata → canonical protocol names
# ---------------------------------------------------------------------------

IKE_VERSION_MAP: Dict[str, str] = {
    "IKEv1":    "IKEv1",
    "IKEv2":    "IKEv2",
    "1":        "IKEv1",
    "2":        "IKEv2",
}

# IKE transform name (from vpn_analysis parser) → KB canonical name
# Format from parser: "ENCR:AES-CBC(256)", "PRF:PRF-HMAC-SHA2-256", etc.
# We map the *base algorithm name* (after "TYPE:") to a KB canonical name.

_IKE_ENCR_TO_CANONICAL: Dict[str, str] = {
    # AES variants — canonical key based on key length
    "AES-CBC":       "AES",
    "AES-CTR":       "AES",
    "AES-GCM-16":   "AES",
    "AES-GCM-12":   "AES",
    "AES-GCM-8":    "AES",
    "AES-CCM-8":    "AES",
    "AES-CCM-12":   "AES",
    "AES-CCM-16":   "AES",
    "3DES":          "3DES (Triple DES)",
    "DES":           "DES",
    "DES-IV64":      "DES",
    "DES-IV32":      "DES",
    "NULL":          "NULL-cipher",
    "CHACHA20-POLY1305": "ChaCha20",
    "CAMELLIA-CBC":  "Camellia",
    "CAMELLIA-CTR":  "Camellia",
    "CAMELLIA-CCM-8":  "Camellia",
    "CAMELLIA-CCM-12": "Camellia",
    "CAMELLIA-CCM-16": "Camellia",
    "RC5":           "RC5",
    "IDEA":          "IDEA",
    "CAST":          "CAST-128",
    "BLOWFISH":      "Blowfish",
}

_IKE_PRF_TO_CANONICAL: Dict[str, str] = {
    "PRF-HMAC-MD5":       "MD5",
    "PRF-HMAC-SHA1":      "SHA-1",
    "PRF-HMAC-TIGER":     "Tiger",
    "PRF-AES128-XCBC":    "AES-128",
    "PRF-HMAC-SHA2-256":  "SHA-256",
    "PRF-HMAC-SHA2-384":  "SHA-384",
    "PRF-HMAC-SHA2-512":  "SHA-512",
    "PRF-AES128-CMAC":    "AES-128",
}

_IKE_INTEG_TO_CANONICAL: Dict[str, str] = {
    "HMAC-MD5-96":        "MD5",
    "HMAC-SHA1-96":       "SHA-1",
    "DES-MAC":            "DES",
    "KPDK-MD5":           "MD5",
    "AES-XCBC-96":        "AES-128",
    "HMAC-SHA2-256-128":  "SHA-256",
    "HMAC-SHA2-384-192":  "SHA-384",
    "HMAC-SHA2-512-256":  "SHA-512",
    "NONE":               None,   # AEAD provides integrity; skip
}

_IKE_DH_TO_CANONICAL: Dict[str, str] = {
    "MODP768":       "DH-768",
    "MODP1024":      "DH-1024",
    "MODP1536":      "DH-1536",
    "MODP2048":      "DH-2048",
    "MODP3072":      "DH-3072",
    "MODP4096":      "DH-4096",
    "MODP6144":      "DH-6144",
    "MODP8192":      "DH-8192",
    "ECP256":        "ECDH-P256",
    "ECP384":        "ECDH-P384",
    "ECP521":        "ECDH-P521",
    "ECP192":        "ECDH-P192",
    "ECP224":        "ECDH-P224",
    "CURVE25519":    "ECDH-Curve25519",
    "CURVE448":      "X448",
    "MODP1024-160":  "DH-1024",
    "MODP2048-224":  "DH-2048",
    "MODP2048-256":  "DH-2048",
    "BRAINPOOL-P224": "ECDH-Brainpool224",
    "BRAINPOOL-P256": "ECDH-Brainpool256",
    "BRAINPOOL-P384": "ECDH-Brainpool384",
    "BRAINPOOL-P512": "ECDH-Brainpool512",
}

_IKE_TYPE_MAP: Dict[str, Dict[str, str]] = {
    "ENCR":  _IKE_ENCR_TO_CANONICAL,
    "PRF":   _IKE_PRF_TO_CANONICAL,
    "INTEG": _IKE_INTEG_TO_CANONICAL,
    "DH":    _IKE_DH_TO_CANONICAL,
}


def _normalize_ike_transform(transform_str: str) -> Optional[str]:
    """Convert a single IKE transform string to a KB canonical name.

    Input format examples:
        ``ENCR:AES-CBC(256)`` → ``AES-256``
        ``PRF:PRF-HMAC-SHA2-256`` → ``SHA-256``
        ``DH:MODP2048`` → ``DH-2048``
    """
    if ":" not in transform_str:
        return None
    type_label, name_with_kl = transform_str.split(":", 1)
    type_label = type_label.strip()
    name_with_kl = name_with_kl.strip()

    # Extract key length if present
    key_len: Optional[int] = None
    base_name = name_with_kl
    if "(" in name_with_kl and name_with_kl.endswith(")"):
        parts = name_with_kl[:-1].split("(", 1)
        base_name = parts[0]
        try:
            key_len = int(parts[1])
        except ValueError:
            pass

    lookup = _IKE_TYPE_MAP.get(type_label)
    if not lookup:
        return None

    canonical = lookup.get(base_name)
    if canonical is None:
        return None  # e.g. INTEG:NONE → skip

    # For ENCR transforms that are key-length dependent (AES, Camellia),
    # append the key length to produce AES-256, Camellia-128, etc.
    if type_label == "ENCR" and key_len and canonical in ("AES", "Camellia"):
        canonical = f"{canonical}-{key_len}"

    return canonical


def _normalize_ike_proposals(proposals_str: str) -> List[str]:
    """Parse the 'proposals' metadata field into a list of canonical algorithm names.

    The proposals field may contain multiple suites separated by ``;``.
    Each suite has comma-separated transforms:
        ``ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048``
    """
    result: list[str] = []
    seen: set[str] = set()

    for suite in proposals_str.split(";"):
        for transform in suite.split(","):
            transform = transform.strip()
            if not transform:
                continue
            canonical = _normalize_ike_transform(transform)
            if canonical and canonical not in seen:
                result.append(canonical)
                seen.add(canonical)

    return result

# ---------------------------------------------------------------------------
# SSH banner → protocol version
# ---------------------------------------------------------------------------


def normalize_ssh_banner(banner: Optional[str]) -> Optional[str]:
    """Extract SSH protocol version from banner string.

    ``SSH-2.0-OpenSSH_8.9p1`` → ``SSHv2``
    ``SSH-1.5-...``            → ``SSHv1``
    ``SSH-1.99-...``           → ``SSHv2``  (1.99 means v2 with v1 compat)
    """
    if not banner:
        return None
    b = banner.strip()
    if b.startswith("SSH-2.") or b.startswith("SSH-1.99"):
        return "SSHv2"
    if b.startswith("SSH-1."):
        return "SSHv1"
    return None


# ===================================================================
# PUBLIC API — normalize functions
# ===================================================================


def normalize_ssh_kex(kex_algorithms: Sequence[str]) -> List[str]:
    """Normalize a list of SSH KEX algorithm strings to canonical names.

    Returns a **flat, deduplicated** list of canonical names.
    """
    result: list[str] = []
    seen: set[str] = set()
    for raw in kex_algorithms:
        entries = SSH_KEX_MAP.get(raw)
        if entries:
            for name, hash_name in entries:
                if name not in seen:
                    result.append(name)
                    seen.add(name)
                if hash_name and hash_name not in seen:
                    result.append(hash_name)
                    seen.add(hash_name)
        else:
            unknown = f"_unknown_kex:{raw}"
            if unknown not in seen:
                result.append(unknown)
                seen.add(unknown)
    return result


def normalize_ssh_host_key_algorithms(algorithms: Sequence[str]) -> List[str]:
    """Normalize SSH host key algorithm strings to canonical names."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in algorithms:
        canonical = SSH_HOST_KEY_MAP.get(raw)
        if canonical:
            if canonical not in seen:
                result.append(canonical)
                seen.add(canonical)
        else:
            unknown = f"_unknown_hostkey:{raw}"
            if unknown not in seen:
                result.append(unknown)
                seen.add(unknown)
    return result


def normalize_ssh_ciphers(ciphers: Sequence[str]) -> List[str]:
    """Normalize SSH cipher strings to canonical names.

    Returns deduplicated list.  For each cipher, emits the cipher name
    and (if applicable) the mode of operation as separate entries.
    """
    result: list[str] = []
    seen: set[str] = set()
    for raw in ciphers:
        entry = SSH_CIPHER_MAP.get(raw)
        if entry:
            cipher_name, mode = entry
            if cipher_name not in seen:
                result.append(cipher_name)
                seen.add(cipher_name)
            if mode and mode not in seen:
                result.append(mode)
                seen.add(mode)
        else:
            unknown = f"_unknown_cipher:{raw}"
            if unknown not in seen:
                result.append(unknown)
                seen.add(unknown)
    return result


def normalize_ssh_macs(macs: Sequence[str]) -> List[str]:
    """Normalize SSH MAC algorithm strings to canonical names."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in macs:
        canonical = SSH_MAC_MAP.get(raw)
        if canonical:
            if canonical not in seen:
                result.append(canonical)
                seen.add(canonical)
        else:
            unknown = f"_unknown_mac:{raw}"
            if unknown not in seen:
                result.append(unknown)
                seen.add(unknown)
    return result


def normalize_tls_cipher(cipher_name: Optional[str], tls_version: Optional[str]) -> List[str]:
    """Normalize a TLS cipher suite string to a list of canonical names.

    For TLS 1.3 IANA names (e.g. ``TLS_AES_256_GCM_SHA384``), uses a
    direct lookup.  For TLS 1.2 OpenSSL names (e.g.
    ``ECDHE-RSA-AES256-GCM-SHA384``), parses the components.
    """
    if not cipher_name:
        return []

    # TLS 1.3 — direct lookup
    if cipher_name in TLS13_CIPHER_MAP:
        return list(TLS13_CIPHER_MAP[cipher_name])

    # TLS 1.2 (OpenSSL style): ECDHE-RSA-AES256-GCM-SHA384
    # Split by hyphen and try to match fragments
    result: list[str] = []
    seen: set[str] = set()

    # Try to parse as: KEX-AUTH-CIPHER-HASH or KEX-AUTH-CIPHER-MODE-HASH
    parts = cipher_name.split("-")

    def _add(name: str) -> None:
        if name and name not in seen:
            result.append(name)
            seen.add(name)

    # Try IANA-style TLS 1.2: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    if cipher_name.startswith("TLS_") and "_WITH_" in cipher_name:
        before_with, after_with = cipher_name.split("_WITH_", 1)
        prefix_parts = before_with.replace("TLS_", "").split("_")
        # prefix_parts: e.g. ["ECDHE", "RSA"]
        if len(prefix_parts) >= 1:
            kex = _TLS_KEX_FRAGMENTS.get(prefix_parts[0])
            if kex:
                _add(kex)
        if len(prefix_parts) >= 2:
            auth = _TLS_AUTH_FRAGMENTS.get(prefix_parts[1])
            if auth:
                _add(auth)
        # after_with: e.g. "AES_256_GCM_SHA384"
        after_normalized = after_with.replace("_", "-")
        _parse_tls12_cipher_hash(after_normalized, _add)
        return result

    # OpenSSL short-name: ECDHE-RSA-AES256-GCM-SHA384
    # First part is usually KEX
    idx = 0
    if idx < len(parts) and parts[idx].upper() in _TLS_KEX_FRAGMENTS:
        kex = _TLS_KEX_FRAGMENTS.get(parts[idx].upper())
        if kex:
            _add(kex)
        idx += 1

    # Second part is usually auth
    if idx < len(parts) and parts[idx].upper() in _TLS_AUTH_FRAGMENTS:
        auth = _TLS_AUTH_FRAGMENTS.get(parts[idx].upper())
        if auth:
            _add(auth)
        idx += 1

    # Remaining is cipher-mode-hash
    remaining = "-".join(parts[idx:])
    _parse_tls12_cipher_hash(remaining, _add)

    if not result:
        _add(f"_unknown_tls_cipher:{cipher_name}")

    return result


def _parse_tls12_cipher_hash(fragment: str, add_fn) -> None:
    """Parse cipher+mode+hash part of a TLS 1.2 cipher string."""
    # Try longest match first for cipher
    upper = fragment.upper()
    matched_cipher = False
    for pattern in sorted(_TLS_CIPHER_FRAGMENTS.keys(), key=len, reverse=True):
        if pattern in upper:
            cipher_name, extra = _TLS_CIPHER_FRAGMENTS[pattern]
            add_fn(cipher_name)
            if extra:
                add_fn(extra)
            matched_cipher = True
            break

    # Try hash match
    matched_hash = False
    for pattern in sorted(_TLS_HASH_FRAGMENTS.keys(), key=len, reverse=True):
        if pattern in upper:
            add_fn(_TLS_HASH_FRAGMENTS[pattern])
            matched_hash = True
            break

    if not matched_cipher and not matched_hash and fragment:
        add_fn(f"_unknown_tls_fragment:{fragment}")


def normalize_tls_version(tls_version: Optional[str]) -> Optional[str]:
    """Normalize a TLS version string to canonical name.

    ``TLSv1.3`` → ``TLSv1.3``, ``TLSv1.2`` → ``TLSv1.2``, etc.
    These already match the JSON names directly.
    """
    if not tls_version:
        return None
    # Already canonical in most cases
    v = tls_version.strip()
    # Handle possible variations
    version_map = {
        "TLSv1.3":     "TLSv1.3",
        "TLSv1.2":     "TLSv1.2",
        "TLSv1.1":     "TLSv1.1",
        "TLSv1.0":     "TLSv1.0",
        "TLSv1":       "TLSv1.0",
        "SSLv3":       "SSLv3",
        "SSLv2":       "SSLv2",
        "DTLSv1.0":    "DTLSv1.0",
        "DTLSv1.2":    "DTLSv1.2",
        "DTLSv1.3":    "DTLSv1.3",
    }
    return version_map.get(v, v)


def normalize_cert_signature(sig_algorithm: Optional[str]) -> Optional[str]:
    """Normalize certificate signature algorithm to canonical hash name."""
    if not sig_algorithm:
        return None
    key = sig_algorithm.strip().lower()
    # Direct lookup
    if key in CERT_SIG_MAP:
        return CERT_SIG_MAP[key]
    # Try partial match: "sha256WithRSAEncryption" → "sha256withrsaencryption"
    for pattern, canonical in CERT_SIG_MAP.items():
        if pattern in key:
            return canonical
    return f"_unknown_sig:{sig_algorithm}"


def normalize_cert_key(
    key_type: Optional[str],
    key_bits: Optional[int],
) -> Optional[str]:
    """Normalize certificate public key to canonical name.

    Examples:
        (``RSA``, 2048) → ``RSA-2048``
        (``EC``, 256)   → ``ECDSA-P256``
        (``Ed25519``, None) → ``Ed25519``
        (``Ed448``, None)   → ``Ed448``
    """
    if not key_type:
        return None
    kt = key_type.strip().lower()

    # Edwards curves — no bit suffix needed
    if kt == "ed25519":
        return "Ed25519"
    if kt == "ed448":
        return "Ed448"

    mapped_type = CERT_KEY_TYPE_MAP.get(kt)
    if not mapped_type:
        return f"_unknown_key:{key_type}"

    if mapped_type == "EC":
        # EC → ECDSA-P{curve}
        curve = EC_BITS_TO_CURVE.get(key_bits or 0)
        if curve:
            return f"ECDSA-{curve}"
        return f"ECDSA-P{key_bits}" if key_bits else "_unknown_key:EC"

    if mapped_type == "RSA":
        return f"RSA-{key_bits}" if key_bits else "RSA-2048"

    if mapped_type == "DSA":
        return f"DSA-{key_bits}" if key_bits else "DSA-1024"

    if mapped_type == "DH":
        return f"DH-{key_bits}" if key_bits else "DH-2048"

    return f"{mapped_type}-{key_bits}" if key_bits else mapped_type


def normalize_quic_versions(versions: Sequence[str]) -> List[str]:
    """Normalize QUIC version hex strings to canonical names."""
    result: list[str] = []
    seen: set[str] = set()
    for v in versions:
        v_lower = v.strip().lower()
        canonical = QUIC_VERSION_MAP.get(v_lower)
        if canonical:
            if canonical not in seen:
                result.append(canonical)
                seen.add(canonical)
        else:
            # Check for draft versions (0xff....)
            if v_lower.startswith("0xff") or v_lower.startswith("0x1"):
                draft_name = "QUIC-draft"
                if draft_name not in seen:
                    result.append(draft_name)
                    seen.add(draft_name)
            else:
                unknown = f"_unknown_quic:{v}"
                if unknown not in seen:
                    result.append(unknown)
                    seen.add(unknown)
    return result


def normalize_vpn_metadata(
    service: Optional[str],
    metadata: Optional[Dict],
) -> List[str]:
    """Extract canonical protocol/algorithm names from VPN analysis metadata.

    Returns both the protocol version (e.g. ``IKEv2``) AND individual
    cryptographic primitives discovered from the ``proposals`` metadata
    field (e.g. ``AES-256``, ``SHA-256``, ``DH-2048``).
    """
    result: list[str] = []
    if not service:
        return result

    svc = service.lower()

    # IKE (IPsec)
    if "ike" in svc:
        ike_version = None
        if metadata:
            ike_version = metadata.get("ike_version")
        if ike_version:
            canonical = IKE_VERSION_MAP.get(ike_version, ike_version)
            result.append(canonical)
            # Check for aggressive mode
            exchange = metadata.get("exchange_type", "") if metadata else ""
            if "aggressive" in exchange.lower():
                result.append("IKEv1-aggressive")
        # Without ike_version in metadata we can't determine the protocol;
        # don't assume IKEv2 — it may just be a failed probe.

        # Extract individual algorithm names from proposals
        if metadata:
            proposals_str = metadata.get("proposals", "")
            if proposals_str:
                algo_names = _normalize_ike_proposals(proposals_str)
                # Add algorithms that aren't already in result
                seen = set(result)
                for algo in algo_names:
                    if algo not in seen:
                        result.append(algo)
                        seen.add(algo)

    # WireGuard — protocol-standard fixed cryptographic primitives
    # (Noise_IK handshake with Curve25519, ChaCha20-Poly1305, BLAKE2s)
    elif "wireguard" in svc:
        result.append("WireGuard")
        result.append("ChaCha20-Poly1305")
        result.append("X25519")
        result.append("BLAKE2s")

    # OpenVPN — protocol detected; internal TLS channel is wrapped in
    # OpenVPN framing and cannot be probed via standard TLS handshake.
    # Record the protocol so it appears in the report.
    elif "openvpn" in svc:
        result.append("OpenVPN")

    return result


def detect_plaintext_service(
    service: Optional[str],
    error: Optional[str],
    supports_tls: Optional[bool] = None,
    tls_version: Optional[str] = None,
    cipher_name: Optional[str] = None,
    metadata: Optional[dict] = None,
) -> Optional[str]:
    """Detect if a service is running in plaintext (no encryption).

    Returns canonical name from knowledge_base_0.json if plaintext detected,
    else None.
    """
    # Explicit plaintext detection from db_crypto
    if error:
        err_lower = error.lower()
        if "plaintext" in err_lower:
            return "no_encryption"
        # MySQL ERR packet: the server responded (service IS running) but
        # rejected the connection before TLS negotiation could begin.
        # We cannot verify encryption ⇒ report conservatively.
        if "mysql_error" in err_lower and supports_tls is None:
            return "no_encryption"

    # Check metadata for a pre-computed canonical name injected by the scanner
    # (e.g. from nmap plaintext TCP service detection).
    if metadata and metadata.get("canonical_name"):
        canonical = metadata["canonical_name"]
        if not tls_version and not cipher_name:
            return canonical

    if service:
        svc = service.lower()
        # MQTT without TLS
        if svc == "mqtt" and not tls_version and not cipher_name:
            return "no_encryption"
        # HTTP without TLS
        if svc == "http" and not tls_version:
            return "HTTP-plaintext"
        # FTP without TLS
        if svc == "ftp" and not tls_version:
            return "FTP-plaintext"
        # Telnet — always plaintext
        if svc == "telnet":
            return "Telnet"
        # SNMP — version-aware plaintext detection
        if svc == "snmp" and not tls_version:
            snmp_ver = (metadata or {}).get("snmp_version", "")
            if snmp_ver == "v1":
                return "SNMPv1-plaintext"
            if snmp_ver == "v2c":
                return "SNMPv2c-plaintext"
            if snmp_ver == "v3":
                return None  # v3 has optional auth/encryption
            return "no_encryption"
        # RDP without TLS (legacy RC4-based "standard security")
        if svc == "rdp" and not tls_version:
            if (metadata or {}).get("rdp_security") == "standard":
                return "RDP-no-TLS"
        # VNC without TLS
        if svc in ("vnc", "rfb") and not tls_version:
            return "VNC-plaintext"
        # RSYNC without TLS
        if svc == "rsync" and not tls_version:
            return "RSYNC-plaintext"
        # Syslog without TLS
        if svc == "syslog" and not tls_version:
            return "Syslog-plaintext"
        # AMQP without TLS
        if svc == "amqp" and not tls_version:
            return "AMQP-plaintext"
        # NFS without TLS
        if svc == "nfs" and not tls_version:
            return "NFS-plaintext"
        # gRPC without TLS
        if svc == "grpc" and not tls_version:
            return "gRPC-plaintext"
        # SIP without TLS
        if svc == "sip" and not tls_version:
            return "SIP-plaintext"
        # iSCSI without TLS
        if svc == "iscsi" and not tls_version:
            return "iSCSI-plaintext"
        # Modbus without TLS
        if svc == "modbus" and not tls_version:
            return "Modbus-plaintext"
        # SMTP without TLS (when called from other_services, not starttls)
        if svc == "smtp" and not tls_version:
            return "SMTP-plaintext"
        # IMAP without TLS
        if svc == "imap" and not tls_version:
            return "IMAP-plaintext"
        # POP3 without TLS
        if svc == "pop3" and not tls_version:
            return "POP3-plaintext"
        # LDAP without TLS
        if svc == "ldap" and not tls_version:
            return "LDAP-plaintext"
        # XMPP without TLS
        if svc in ("xmpp", "xmpp-c2s", "xmpp-s2s") and not tls_version:
            return "XMPP-plaintext"

    # DB service with supports_tls=False
    if supports_tls is False:
        return "no_encryption"

    return None


def normalize_smb(
    smb1_supported: bool,
    signing_required: bool,
    signing_enabled: bool,
) -> List[str]:
    """Return a list of canonical KB names for SMB findings.

    - SMBv1 active          → "SMBv1"  (critical: EternalBlue/WannaCry)
    - signing not required  → "SMB-no-signing"  (high: relay attacks)
    """
    findings: List[str] = []
    if smb1_supported:
        findings.append("SMBv1")
    if not signing_required:
        findings.append("SMB-no-signing")
    return findings
