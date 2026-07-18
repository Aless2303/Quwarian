"""Credentialed host inspection package.

This package implements the authenticated (credentialed) deep-analysis layer
that runs ON TOP of the existing unauthenticated network scan. It logs into a
discovered host over SSH, enumerates the services actually running there,
resolves the runtime/library version behind each open port, and validates
whether the cryptographic remediation recommended by the unauthenticated scan
is actually achievable on that runtime.

All verdicts are DETERMINISTIC and derived from a documented capability matrix
(``capability_matrix.json``). There is no AI / LLM involvement at any stage.
"""
from __future__ import annotations

from .capability import (
    CapabilityVerdict,
    build_sequenced_remediation,
    check_support,
    load_capability_matrix,
)

__all__ = [
    "CapabilityVerdict",
    "build_sequenced_remediation",
    "check_support",
    "load_capability_matrix",
]
