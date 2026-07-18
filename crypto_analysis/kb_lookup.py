"""Knowledge-base lookup engine.

Loads ``knowledge_base_0.json`` once, builds an in-memory index keyed by
the canonical algorithm name (``name``), and exposes a simple API:

    kb = KnowledgeBase.from_file("knowledge_base_0.json")
    entry = kb.lookup("AES-256")     # → KBEntry(...)
    entry = kb.lookup("_unknown_x")  # → None

Every canonical name emitted by the normalizer can be matched directly
against this index.  If no match is found, the caller decides how to
handle the unknown (log it, flag it, etc.).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class DeviceAdvice:
    """Migration advice for one device type."""
    device_type: str           # pc / router / switch / server / embedded / general
    recommendation: str
    estimated_time: str
    steps: str


@dataclass(frozen=True)
class KBEntry:
    """One entry from knowledge_base_0.json."""
    name: str                  # canonical name (e.g. "AES-256")
    type: str                  # category: symmetric / asymmetric / hash / protocol / ...
    status: str                # severity: low / medium / high / critical
    attack: Optional[str]      # attack description (Grover's, Shor's, etc.) or None
    oid: Optional[str]         # OID if available
    advice: Dict[str, DeviceAdvice]  # device_type → DeviceAdvice


# ── Severity helpers ──────────────────────────────────────────────────────────

# Numeric severity for ordering / comparison.
SEVERITY_ORDER: Dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def severity_value(status: str) -> int:
    """Return numeric severity (higher = worse).  Unknown → -1."""
    return SEVERITY_ORDER.get(status, -1)


def worst_status(statuses: List[str]) -> str:
    """Return the highest severity from a list of status strings."""
    if not statuses:
        return "low"
    return max(statuses, key=lambda s: SEVERITY_ORDER.get(s, -1))


# ── KnowledgeBase class ──────────────────────────────────────────────────────

class KnowledgeBase:
    """In-memory index over ``knowledge_base_0.json``.

    Usage::

        kb = KnowledgeBase.from_file("knowledge_base_0.json")
        entry = kb.lookup("AES-256")
    """

    def __init__(self, entries: List[KBEntry]) -> None:
        self._entries = entries
        self._index: Dict[str, KBEntry] = {e.name: e for e in entries}

    # ── Constructors ──────────────────────────────────────────────────────

    @classmethod
    def from_file(cls, path: str | Path) -> "KnowledgeBase":
        """Load the knowledge base from a JSON file."""
        p = Path(path)
        with p.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        return cls.from_raw(raw)

    @classmethod
    def from_raw(cls, raw: List[Dict[str, Any]]) -> "KnowledgeBase":
        """Build from already-parsed JSON list."""
        entries: List[KBEntry] = []
        for item in raw:
            advice_dict: Dict[str, DeviceAdvice] = {}
            raw_advice = item.get("advice") or {}
            for dev_type, dev_data in raw_advice.items():
                if isinstance(dev_data, dict):
                    advice_dict[dev_type] = DeviceAdvice(
                        device_type=dev_type,
                        recommendation=dev_data.get("recommendation", ""),
                        estimated_time=dev_data.get("estimated_time", ""),
                        steps=dev_data.get("steps", ""),
                    )
                elif isinstance(dev_data, str):
                    # Some entries have advice.general as a plain string
                    advice_dict[dev_type] = DeviceAdvice(
                        device_type=dev_type,
                        recommendation=dev_data,
                        estimated_time="",
                        steps="",
                    )
            entries.append(
                KBEntry(
                    name=item["name"],
                    type=item.get("type", ""),
                    status=item.get("status", "low"),
                    attack=item.get("attack"),
                    oid=item.get("oid"),
                    advice=advice_dict,
                )
            )
        return cls(entries)

    # ── Lookup API ────────────────────────────────────────────────────────

    def lookup(self, canonical_name: str) -> Optional[KBEntry]:
        """Look up a canonical algorithm name.

        Returns *None* if not found (the name starts with ``_unknown`` or
        simply isn't in the KB).
        """
        return self._index.get(canonical_name)

    def lookup_many(self, names: List[str]) -> List[Optional[KBEntry]]:
        """Look up multiple names at once.  Preserves order."""
        return [self._index.get(n) for n in names]

    def get_advice_for_device(
        self,
        canonical_name: str,
        device_type: str,
    ) -> Optional[DeviceAdvice]:
        """Return migration advice for a specific device type.

        Falls back to ``general`` if the specific device type is not present.
        """
        entry = self._index.get(canonical_name)
        if not entry:
            return None
        advice = entry.advice.get(device_type)
        if advice:
            return advice
        return entry.advice.get("general")

    # ── Introspection ─────────────────────────────────────────────────────

    @property
    def all_names(self) -> List[str]:
        """All canonical names in the KB."""
        return list(self._index.keys())

    @property
    def size(self) -> int:
        return len(self._entries)

    def __contains__(self, name: str) -> bool:
        return name in self._index

    def __len__(self) -> int:
        return len(self._entries)
