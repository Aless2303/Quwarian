"""Tests for crypto_analysis.kb_lookup."""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from crypto_analysis.kb_lookup import (
    DeviceAdvice,
    KBEntry,
    KnowledgeBase,
    severity_value,
    worst_status,
)

# Path to the real knowledge base
KB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "knowledge_base_0.json")


def _load_real_kb() -> KnowledgeBase:
    return KnowledgeBase.from_file(KB_PATH)


# ── Minimal test fixture ─────────────────────────────────────────────────────

MINI_KB_RAW = [
    {
        "type": "symmetric",
        "name": "AES-256",
        "status": "low",
        "advice": {
            "general": "NIST-approved post-quantum symmetric cipher."
        },
    },
    {
        "type": "symmetric",
        "name": "3DES (Triple DES)",
        "status": "high",
        "attack": "Grover's algorithm",
        "oid": "1.2.840.113549.3.7",
        "advice": {
            "pc": {
                "recommendation": "Disable and migrate to AES-256.",
                "estimated_time": "1-2 hours",
                "steps": "1. Scan. 2. Backup. 3. Migrate.",
            },
            "server": {
                "recommendation": "Remove from TLS/SSH.",
                "estimated_time": "1-3 hours",
                "steps": "1. Grep. 2. Fix. 3. Restart.",
            },
        },
    },
    {
        "type": "hash",
        "name": "SHA-1",
        "status": "high",
        "attack": "Collision attacks",
    },
    {
        "type": "protocol",
        "name": "SSLv2",
        "status": "critical",
        "attack": "DROWN attack (CVE-2016-0800), multiple fatal flaws",
    },
]


class TestKnowledgeBaseFromRaw(unittest.TestCase):
    """Build KB from raw dicts."""

    def setUp(self) -> None:
        self.kb = KnowledgeBase.from_raw(MINI_KB_RAW)

    def test_size(self) -> None:
        self.assertEqual(self.kb.size, 4)
        self.assertEqual(len(self.kb), 4)

    def test_all_names(self) -> None:
        names = self.kb.all_names
        self.assertIn("AES-256", names)
        self.assertIn("3DES (Triple DES)", names)
        self.assertIn("SHA-1", names)
        self.assertIn("SSLv2", names)

    def test_contains(self) -> None:
        self.assertIn("AES-256", self.kb)
        self.assertNotIn("AES-512", self.kb)


class TestLookup(unittest.TestCase):
    """lookup() and lookup_many()."""

    def setUp(self) -> None:
        self.kb = KnowledgeBase.from_raw(MINI_KB_RAW)

    def test_exact_match(self) -> None:
        entry = self.kb.lookup("AES-256")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.name, "AES-256")
        self.assertEqual(entry.type, "symmetric")
        self.assertEqual(entry.status, "low")
        self.assertIsNone(entry.attack)

    def test_match_with_attack(self) -> None:
        entry = self.kb.lookup("3DES (Triple DES)")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.status, "high")
        self.assertEqual(entry.attack, "Grover's algorithm")
        self.assertEqual(entry.oid, "1.2.840.113549.3.7")

    def test_unknown_returns_none(self) -> None:
        self.assertIsNone(self.kb.lookup("DOES-NOT-EXIST"))

    def test_unknown_prefix_returns_none(self) -> None:
        self.assertIsNone(self.kb.lookup("_unknown_kex:foo"))

    def test_lookup_many(self) -> None:
        results = self.kb.lookup_many(["AES-256", "NOPE", "SHA-1"])
        self.assertEqual(len(results), 3)
        self.assertIsNotNone(results[0])
        self.assertEqual(results[0].name, "AES-256")
        self.assertIsNone(results[1])
        self.assertIsNotNone(results[2])
        self.assertEqual(results[2].name, "SHA-1")


class TestAdvice(unittest.TestCase):
    """Advice retrieval per device type."""

    def setUp(self) -> None:
        self.kb = KnowledgeBase.from_raw(MINI_KB_RAW)

    def test_specific_device(self) -> None:
        advice = self.kb.get_advice_for_device("3DES (Triple DES)", "pc")
        self.assertIsNotNone(advice)
        self.assertIsInstance(advice, DeviceAdvice)
        self.assertEqual(advice.device_type, "pc")
        self.assertIn("AES-256", advice.recommendation)
        self.assertEqual(advice.estimated_time, "1-2 hours")

    def test_fallback_to_general(self) -> None:
        advice = self.kb.get_advice_for_device("AES-256", "router")
        self.assertIsNotNone(advice)
        self.assertEqual(advice.device_type, "general")
        self.assertIn("NIST", advice.recommendation)

    def test_no_advice_for_missing_algo(self) -> None:
        advice = self.kb.get_advice_for_device("NONEXISTENT", "pc")
        self.assertIsNone(advice)

    def test_no_advice_when_no_device_no_general(self) -> None:
        # SHA-1 has no advice dict at all
        advice = self.kb.get_advice_for_device("SHA-1", "embedded")
        self.assertIsNone(advice)

    def test_string_general_advice(self) -> None:
        """When advice.general is a plain string (not a dict)."""
        advice = self.kb.get_advice_for_device("AES-256", "general")
        self.assertIsNotNone(advice)
        self.assertIn("NIST", advice.recommendation)
        self.assertEqual(advice.estimated_time, "")  # string-style has no estimated_time


class TestSeverityHelpers(unittest.TestCase):
    """severity_value() and worst_status()."""

    def test_severity_values(self) -> None:
        self.assertEqual(severity_value("low"), 0)
        self.assertEqual(severity_value("medium"), 1)
        self.assertEqual(severity_value("high"), 2)
        self.assertEqual(severity_value("critical"), 3)
        self.assertEqual(severity_value("unknown"), -1)

    def test_worst_status_single(self) -> None:
        self.assertEqual(worst_status(["low"]), "low")
        self.assertEqual(worst_status(["critical"]), "critical")

    def test_worst_status_mixed(self) -> None:
        self.assertEqual(worst_status(["low", "medium", "high"]), "high")
        self.assertEqual(worst_status(["low", "critical", "medium"]), "critical")

    def test_worst_status_empty(self) -> None:
        self.assertEqual(worst_status([]), "low")

    def test_worst_status_all_same(self) -> None:
        self.assertEqual(worst_status(["medium", "medium", "medium"]), "medium")


class TestKBFromFile(unittest.TestCase):
    """Load the real knowledge_base_0.json file."""

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_load_real_kb(self) -> None:
        kb = _load_real_kb()
        self.assertGreater(kb.size, 100)  # we know there are ~153 entries

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_all_known_statuses(self) -> None:
        kb = _load_real_kb()
        for name in kb.all_names:
            entry = kb.lookup(name)
            self.assertIn(entry.status, ("low", "medium", "high", "critical"),
                          f"{name} has invalid status: {entry.status}")

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_critical_algorithms_present(self) -> None:
        """Spot-check that well-known critical entries exist."""
        kb = _load_real_kb()
        for name in ["DES", "RC4", "MD5", "SSLv2", "SSLv3"]:
            entry = kb.lookup(name)
            self.assertIsNotNone(entry, f"{name} should be in KB")
            self.assertIn(entry.status, ("high", "critical"),
                          f"{name} should be high severity")

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_safe_algorithms_present(self) -> None:
        """Spot-check low-risk entries."""
        kb = _load_real_kb()
        for name in ["AES-256", "ChaCha20-Poly1305"]:
            entry = kb.lookup(name)
            self.assertIsNotNone(entry, f"{name} should be in KB")
            self.assertEqual(entry.status, "low",
                             f"{name} should be low risk")

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_ed25519_status(self) -> None:
        """Ed25519 is medium risk in KB (quantum-vulnerable)."""
        kb = _load_real_kb()
        entry = kb.lookup("Ed25519")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.status, "medium")

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_x25519_status(self) -> None:
        """X25519 is medium risk in KB (quantum-vulnerable key exchange)."""
        kb = _load_real_kb()
        entry = kb.lookup("X25519")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.status, "medium")

    @unittest.skipUnless(os.path.exists(KB_PATH), "KB file not available")
    def test_normalizer_canonical_names_coverage(self) -> None:
        """Verify key canonical names from the normalizer exist in the real KB."""
        kb = _load_real_kb()
        # Names the normalizer is expected to emit (from the mapping tables)
        expected = [
            "AES-128", "AES-256", "AES-GCM-128", "AES-GCM-256",
            "3DES (Triple DES)", "ChaCha20-Poly1305", "RC4",
            "SHA-1", "SHA-256", "SHA-384", "SHA-512", "MD5",
            "HMAC-SHA1", "HMAC-SHA256", "HMAC-SHA512",
            "HMAC-SHA2-256-ETM", "HMAC-SHA2-512-ETM",
            "UMAC-64", "UMAC-128",
            "X25519", "Ed25519", "Ed448",
            "ECDH-P256", "ECDH-P384", "ECDH-P521",
            "ECDSA-P256", "ECDSA-P384",
            "RSA-1024", "RSA-2048", "RSA-4096",
            "DH-1024", "DH-2048", "DH-4096",
            "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3",
            "SSLv2", "SSLv3", "SSHv1", "SSHv2",
            "IKEv1", "IKEv2", "WireGuard",
            "QUICv1", "QUICv2",
            "no_encryption", "CBC", "CTR",
        ]
        missing = [n for n in expected if n not in kb]
        self.assertEqual(missing, [],
                         f"Canonical names missing from KB: {missing}")


if __name__ == "__main__":
    unittest.main()
