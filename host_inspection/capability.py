"""Deterministic capability checking for credentialed remediation validation.

Given a runtime/library detected on a host (e.g. ``openssl 1.0.2k``,
``openssh 8.9p1``, ``jdk 1.8.0_292``) and a cryptographic feature that a
remediation recommendation wants to enable (e.g. ``TLS1.3`` or ``SHA3``),
this module answers a single deterministic question:

    Is that feature actually supported by the detected runtime version?

If yes, the original recommendation is validated as-is. If no, the module
produces a *sequenced* remediation: first upgrade the runtime to the minimum
version that supports the feature, then apply the original change.

The data backing these answers lives in ``capability_matrix.json`` next to
this file. Every entry traces to a documented release — there is no AI / LLM
involvement, no network lookup, and the results are fully reproducible.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, Optional, Tuple

_MATRIX_PATH = Path(__file__).resolve().parent / "capability_matrix.json"

# Comparable version tuple. A trailing letter (OpenSSL "1.1.1w") is encoded as
# its ordinal so "1.1.1w" > "1.1.1" > "1.1.0".
VersionTuple = Tuple[int, ...]


@dataclass(frozen=True)
class CapabilityVerdict:
    """Outcome of a single capability check.

    Attributes
    ----------
    status : str
        One of ``"supported"``, ``"unsupported"`` or ``"unknown"``.
        ``"unknown"`` means the runtime or feature is not in the matrix, or the
        detected version could not be parsed — the recommendation is neither
        confirmed nor blocked, consistent with the knowledge-base "unknown"
        philosophy.
    runtime : str
        Canonical runtime key (e.g. ``"openssl"``).
    runtime_display : str
        Human-readable runtime name (e.g. ``"OpenSSL"``).
    feature : str
        Canonical feature key after alias resolution (e.g. ``"TLS1.3"``).
    detected_version : str | None
        Raw detected version string, as provided by the caller.
    min_version : str | None
        Minimum runtime version that supports the feature (when known).
    reference : str | None
        Documented source of the minimum-version fact.
    reason : str
        Short English explanation of the verdict.
    """

    status: str
    runtime: str
    runtime_display: str
    feature: str
    detected_version: Optional[str]
    min_version: Optional[str]
    reference: Optional[str]
    reason: str


@lru_cache(maxsize=1)
def load_capability_matrix(path: Optional[str] = None) -> Dict:
    """Load and cache the capability matrix JSON.

    Parameters
    ----------
    path : str, optional
        Override path to the matrix file (mainly for tests). Defaults to
        ``capability_matrix.json`` next to this module.
    """
    matrix_path = Path(path) if path else _MATRIX_PATH
    with matrix_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _parse_generic(raw: str) -> Optional[VersionTuple]:
    """Parse a dotted version like ``3.6.5`` into a comparable tuple."""
    nums = re.findall(r"\d+", raw)
    if not nums:
        return None
    return tuple(int(n) for n in nums)


def _parse_openssl(raw: str) -> Optional[VersionTuple]:
    """Parse an OpenSSL version like ``1.1.1w`` or ``3.0.2``.

    The optional trailing letter is encoded as its 1-based position so that
    ``1.1.1w`` compares greater than ``1.1.1``.
    """
    match = re.search(r"(\d+)\.(\d+)\.(\d+)([a-z]?)", raw.lower())
    if not match:
        return _parse_generic(raw)
    major, minor, patch, letter = match.groups()
    letter_ord = (ord(letter) - ord("a") + 1) if letter else 0
    return (int(major), int(minor), int(patch), letter_ord)


def _parse_openssh(raw: str) -> Optional[VersionTuple]:
    """Parse an OpenSSH version like ``8.9p1`` or ``7.2`` into ``(major, minor)``.

    The portable suffix (``p1``) is intentionally ignored — it does not affect
    feature availability.
    """
    match = re.search(r"(\d+)\.(\d+)", raw)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)))


def _parse_jdk(raw: str) -> Optional[VersionTuple]:
    """Parse a Java/JDK version into a single comparable major number.

    Handles both the legacy scheme (``1.8.0_292`` -> 8) and the modern scheme
    (``11.0.2`` -> 11, ``17`` -> 17).
    """
    match = re.search(r"(\d+)(?:\.(\d+))?", raw)
    if not match:
        return None
    first = int(match.group(1))
    second = match.group(2)
    if first == 1 and second is not None:
        # Legacy "1.X" scheme: the feature-relevant major is X.
        return (int(second),)
    return (first,)


_PARSERS = {
    "openssl": _parse_openssl,
    "openssh": _parse_openssh,
    "jdk": _parse_jdk,
    "generic": _parse_generic,
}


def parse_version(scheme: str, raw: str) -> Optional[VersionTuple]:
    """Parse a raw version string under the given runtime version scheme."""
    if not raw:
        return None
    parser = _PARSERS.get(scheme, _parse_generic)
    return parser(raw.strip())


def _is_at_least(detected: VersionTuple, minimum: VersionTuple) -> bool:
    """Return True if ``detected`` >= ``minimum`` (tuples zero-padded)."""
    length = max(len(detected), len(minimum))
    det = detected + (0,) * (length - len(detected))
    mini = minimum + (0,) * (length - len(minimum))
    return det >= mini


def _resolve_feature(matrix: Dict, feature: str) -> str:
    """Resolve a feature name through the alias table to its canonical key."""
    aliases = matrix.get("feature_aliases", {})
    return aliases.get(feature, feature)


def check_support(
    runtime: str,
    version: Optional[str],
    feature: str,
    matrix: Optional[Dict] = None,
) -> CapabilityVerdict:
    """Determine whether ``feature`` is supported by ``runtime`` at ``version``.

    Parameters
    ----------
    runtime : str
        Runtime key, e.g. ``"openssl"``, ``"openssh"``, ``"jdk"``.
    version : str | None
        Detected version string, e.g. ``"1.0.2k"``. ``None``/empty yields an
        ``"unknown"`` verdict.
    feature : str
        Feature or algorithm name (aliases are resolved automatically).
    matrix : dict, optional
        Pre-loaded matrix (defaults to the bundled one).

    Returns
    -------
    CapabilityVerdict
    """
    matrix = matrix if matrix is not None else load_capability_matrix()
    runtime_key = (runtime or "").strip().lower()
    runtimes = matrix.get("runtimes", {})
    # Normalize detection variants (libressl/boringssl -> openssl, golang -> go …).
    runtime_aliases = {
        k.strip().lower(): v
        for k, v in matrix.get("runtime_aliases", {}).items()
        if not k.startswith("_")
    }
    runtime_key = runtime_aliases.get(runtime_key, runtime_key)
    canonical_feature = _resolve_feature(matrix, feature)

    runtime_entry = runtimes.get(runtime_key)
    if runtime_entry is None:
        return CapabilityVerdict(
            status="unknown",
            runtime=runtime_key,
            runtime_display=runtime or runtime_key,
            feature=canonical_feature,
            detected_version=version,
            min_version=None,
            reference=None,
            reason=f"Runtime '{runtime_key}' is not in the capability matrix.",
        )

    display = runtime_entry.get("display_name", runtime_key)
    feature_entry = runtime_entry.get("features", {}).get(canonical_feature)
    if feature_entry is None:
        return CapabilityVerdict(
            status="unknown",
            runtime=runtime_key,
            runtime_display=display,
            feature=canonical_feature,
            detected_version=version,
            min_version=None,
            reference=None,
            reason=f"Feature '{canonical_feature}' is not tracked for {display}.",
        )

    min_version = feature_entry["min_version"]
    reference = feature_entry.get("reference")
    scheme = runtime_entry.get("version_scheme", "generic")

    detected_tuple = parse_version(scheme, version) if version else None
    min_tuple = parse_version(scheme, min_version)

    if detected_tuple is None or min_tuple is None:
        return CapabilityVerdict(
            status="unknown",
            runtime=runtime_key,
            runtime_display=display,
            feature=canonical_feature,
            detected_version=version,
            min_version=min_version,
            reference=reference,
            reason=f"Could not parse version '{version}' for {display}.",
        )

    if _is_at_least(detected_tuple, min_tuple):
        return CapabilityVerdict(
            status="supported",
            runtime=runtime_key,
            runtime_display=display,
            feature=canonical_feature,
            detected_version=version,
            min_version=min_version,
            reference=reference,
            reason=(
                f"{display} {version} supports {canonical_feature} "
                f"(available since {display} {min_version})."
            ),
        )

    return CapabilityVerdict(
        status="unsupported",
        runtime=runtime_key,
        runtime_display=display,
        feature=canonical_feature,
        detected_version=version,
        min_version=min_version,
        reference=reference,
        reason=(
            f"{display} {version} does NOT support {canonical_feature}; "
            f"it requires {display} >= {min_version}."
        ),
    )


def build_sequenced_remediation(
    verdict: CapabilityVerdict,
    original_recommendation: str,
) -> str:
    """Build a remediation string adjusted to the capability verdict.

    - ``supported``  -> the original recommendation, marked as validated.
    - ``unsupported`` -> a two-step sequence: upgrade the runtime first, then
      apply the original recommendation.
    - ``unknown``    -> the original recommendation with a note that it could
      not be validated against the runtime.
    """
    if verdict.status == "supported":
        return (
            f"[Validated on host] {original_recommendation} "
            f"({verdict.runtime_display} {verdict.detected_version} already "
            f"supports {verdict.feature}.)"
        )

    if verdict.status == "unsupported":
        ref = f" (since {verdict.runtime_display} {verdict.min_version}"
        ref = f"{ref}; {verdict.reference})" if verdict.reference else f"{ref})"
        return (
            f"[Prerequisite required] The recommended change is not yet "
            f"achievable on this host: {verdict.runtime_display} "
            f"{verdict.detected_version} does not support {verdict.feature}{ref}. "
            f"Step 1 — upgrade {verdict.runtime_display} to version "
            f"{verdict.min_version} or newer. "
            f"Step 2 — then apply: {original_recommendation}"
        )

    return (
        f"[Not validated on host] {original_recommendation} "
        f"(Could not confirm {verdict.feature} support: {verdict.reason})"
    )
