"""Reactive, cryptographically-scoped remediation validation.

This module answers ONE question, only when a weak cryptographic primitive has
actually been found: *can the recommended modern replacement be applied on this
host's runtime, or is a runtime upgrade a prerequisite?*

It deliberately does NOT audit software versions for their own sake. A runtime
upgrade is proposed only when the specific cryptographic replacement is not
supported by the detected runtime — never because a version is simply old. If
an old runtime already supports the replacement (e.g. a legacy JDK that already
supports SHA-2), no upgrade is suggested. This keeps the platform a
cryptographic posture tool, not a generic patch scanner.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .capability import check_support, load_capability_matrix

# Assessment outcomes.
STATUS_VALIDATED = "validated"          # replacement is supported -> apply directly
STATUS_PREREQUISITE = "prerequisite"    # replacement needs a runtime upgrade first
STATUS_NOT_APPLICABLE = "not_applicable"  # no known crypto replacement for this finding
STATUS_UNKNOWN = "unknown"              # runtime/version could not be validated

# Some runtimes ship an EARLIER native post-quantum hybrid key exchange before the
# standardized ML-KEM one. When the runtime is too old for ML-KEM but new enough
# for this earlier hybrid, it is a genuine PQ interim (real quantum protection now)
# — far better advice than falling back to a purely classical primitive. Keyed by
# canonical runtime; the feature name is checked against the same capability matrix,
# so this stays data-driven and extends to any future runtime with the same story.
_INTERIM_PQ_KEX: Dict[str, "tuple[str, str]"] = {
    "openssh": (
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512 (a post-quantum hybrid key exchange available from "
        "OpenSSH 8.5)",
    ),
}

# Replacement capabilities that are present in EVERY currently-maintained
# cryptographic library (all shipped for a decade-plus, no meaningful version
# gate). When the detected runtime is unknown or its version cannot be parsed —
# the common reality on arbitrary infrastructure the tool has never seen — we can
# still confidently validate a migration TO one of these, rather than punting.
# Purely post-quantum or TLS 1.3-era targets are deliberately excluded: those have
# real version gates and must be verified against the concrete runtime.
_UNIVERSAL_FEATURES = frozenset({"SHA2", "AES-GCM", "TLS1.2"})


@dataclass(frozen=True)
class RemediationAssessment:
    """Result of validating a finding's recommended replacement on a host."""

    status: str
    canonical_name: str
    recommended_label: Optional[str]
    recommended_feature: Optional[str]
    runtime: Optional[str]
    runtime_version: Optional[str]
    min_version: Optional[str]
    note: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "canonical_name": self.canonical_name,
            "recommended_label": self.recommended_label,
            "recommended_feature": self.recommended_feature,
            "runtime": self.runtime,
            "runtime_version": self.runtime_version,
            "min_version": self.min_version,
            "note": self.note,
        }


def _normalize_target_key(name: str) -> str:
    return (name or "").strip().upper()


def lookup_replacement(
    canonical_name: str,
    matrix: Optional[Dict] = None,
    kb_type: Optional[str] = None,
) -> Optional[Dict[str, str]]:
    """Return the recommended replacement for a weak primitive, or None.

    Resolution order:
      1. An explicit, runtime-version-gated entry in ``remediation_targets``
         (resolved through ``target_aliases``, tolerant of a descriptive
         parenthetical such as ``"3DES (Triple DES)"``).
      2. A blanket entry in ``category_targets`` keyed by the finding's
         ``kb_type`` (e.g. every ``symmetric`` cipher -> AES-256-GCM), so that
         every catalogued weak primitive has a recommended replacement to
         validate against the host runtime.
    """
    matrix = matrix if matrix is not None else load_capability_matrix()
    targets = matrix.get("remediation_targets", {})
    aliases = matrix.get("target_aliases", {})

    # Build a case-insensitive view once per call (small tables).
    alias_ci = {_normalize_target_key(k): v for k, v in aliases.items()}
    targets_ci = {
        _normalize_target_key(k): v
        for k, v in targets.items()
        if not k.startswith("_")
    }

    # Try several normalized forms of the detected name. KB canonical names
    # often carry a descriptive parenthetical (e.g. "3DES (Triple DES)") that
    # must still resolve to the bare target key ("3DES").
    candidates = [canonical_name]
    stripped = re.sub(r"\s*\([^)]*\)", "", canonical_name).strip()
    if stripped and stripped != canonical_name:
        candidates.append(stripped)

    for cand in candidates:
        key = _normalize_target_key(cand)
        resolved = alias_ci.get(key, cand)
        entry = targets_ci.get(_normalize_target_key(resolved))
        if entry is not None:
            return entry

    # Category fallback: every catalogued primitive carries a KB type, so a
    # weak member of a known family inherits the family's modern replacement.
    if kb_type:
        categories = matrix.get("category_targets", {})
        categories_ci = {
            _normalize_target_key(k): v
            for k, v in categories.items()
            if not k.startswith("_")
        }
        entry = categories_ci.get(_normalize_target_key(kb_type))
        if entry is not None:
            return entry
    return None


def _select_runtime(service_runtimes: List[Dict[str, Any]], matrix: Dict) -> Optional[Dict[str, Any]]:
    """Pick the first runtime that the capability matrix knows about."""
    known = matrix.get("runtimes", {})
    aliases = {
        k.strip().lower(): v
        for k, v in matrix.get("runtime_aliases", {}).items()
        if not k.startswith("_")
    }
    for rt in service_runtimes or []:
        name = (rt.get("name") or "").strip().lower()
        if name in known or aliases.get(name) in known:
            return rt
    # Fall back to the first runtime even if unknown, so we can report 'unknown'.
    return (service_runtimes or [None])[0]


def evaluate_remediation(
    canonical_name: str,
    service_runtimes: List[Dict[str, Any]],
    matrix: Optional[Dict] = None,
    kb_type: Optional[str] = None,
) -> RemediationAssessment:
    """Validate the recommended replacement for one finding against a host runtime.

    Parameters
    ----------
    canonical_name : str
        Detected weak primitive (the crypto finding's canonical name).
    service_runtimes : list[dict]
        Runtimes detected on the service's port, each ``{"name", "version"}``.
        Typically from credentialed host inspection.
    kb_type : str | None
        The knowledge-base category of the finding (e.g. ``symmetric``,
        ``hash``, ``protocol``). Enables category-based replacement resolution
        when no explicit, runtime-gated entry exists for the exact primitive.
    """
    matrix = matrix if matrix is not None else load_capability_matrix()

    replacement = lookup_replacement(canonical_name, matrix, kb_type)
    if replacement is None:
        return RemediationAssessment(
            status=STATUS_NOT_APPLICABLE,
            canonical_name=canonical_name,
            recommended_label=None,
            recommended_feature=None,
            runtime=None,
            runtime_version=None,
            min_version=None,
            note="No catalogued cryptographic replacement for this finding.",
        )

    feature = replacement["replacement_feature"]
    label = replacement.get("replacement_label", feature)
    # A same-family stronger CLASSICAL option that needs NO new runtime capability
    # (a bigger DH group / ECDH curve / RSA key). If the modern replacement isn't
    # supported, this fallback is fully adequate -> the verdict stays VALIDATED.
    fallback = replacement.get("fallback_label")
    # A POST-QUANTUM target (ML-KEM/ML-DSA) with a classical stop-gap. The classical
    # interim is NOT equivalent (no PQ resistance), so when the runtime lacks PQ we
    # report PREREQUISITE (upgrade for PQ) while naming the interim.
    interim = replacement.get("interim_label")
    # A pure key-size / configuration / protocol change — achievable on any runtime.
    always = replacement.get("always_available", False)
    change_desc = replacement.get("change_desc", "key-size / configuration change")

    runtime = _select_runtime(service_runtimes, matrix)
    rt_name = runtime.get("name") if runtime else None
    rt_version = runtime.get("version") if runtime else None

    # Key-size / configuration / protocol changes are always achievable — they are
    # NOT limited by the detected library version (it is not a capability gap).
    if always:
        where = f" (detected {rt_name} {rt_version})" if rt_name else ""
        return RemediationAssessment(
            status=STATUS_VALIDATED,
            canonical_name=canonical_name, recommended_label=label,
            recommended_feature=feature, runtime=rt_name, runtime_version=rt_version,
            min_version=None,
            note=(
                f"Migrating {canonical_name} → {label} is a {change_desc}, not a "
                f"library-version limitation{where} — adopt it per the recommendation "
                f"above. No runtime/library upgrade is required for this."
            ),
        )

    if not rt_name:
        if fallback:
            return RemediationAssessment(
                status=STATUS_VALIDATED,
                canonical_name=canonical_name, recommended_label=label,
                recommended_feature=feature, runtime=None, runtime_version=None,
                min_version=None,
                note=(
                    f"Migrating {canonical_name} → {label} (or {fallback}): {fallback} "
                    f"is achievable on any runtime, so no upgrade is required."
                ),
            )
        return RemediationAssessment(
            status=STATUS_UNKNOWN,
            canonical_name=canonical_name, recommended_label=label,
            recommended_feature=feature, runtime=None, runtime_version=None,
            min_version=None,
            note=(
                f"Recommended replacement is {label}, but no runtime was "
                f"identified on this service to validate support."
            ),
        )

    verdict = check_support(rt_name, rt_version, feature, matrix)

    if verdict.status == "supported":
        note = (
            f"The recommended replacement for {canonical_name} — {label} — is supported "
            f"by the detected {verdict.runtime_display} {rt_version}, so it can be applied "
            f"directly; no runtime upgrade required."
        )
        status = STATUS_VALIDATED
    elif verdict.status == "unsupported":
        if interim:
            # Post-quantum target the runtime cannot provide yet: surface the
            # upgrade. Before falling back to a purely classical interim, check
            # whether this runtime already offers an EARLIER native PQ hybrid
            # (e.g. OpenSSH sntrup761x25519 before ML-KEM) — that is a real PQ
            # stop-gap and much better advice than a classical-only fallback.
            pq_interim = None
            if feature == "PQ-KEM-hybrid":
                entry = _INTERIM_PQ_KEX.get(verdict.runtime)
                if entry and check_support(
                    rt_name, rt_version, entry[0], matrix
                ).status == "supported":
                    pq_interim = entry[1]
            if pq_interim:
                note = (
                    f"{canonical_name} is quantum-vulnerable; the standardized "
                    f"post-quantum target {label} requires {verdict.runtime_display} "
                    f"{verdict.min_version}+ (detected {rt_version}). Meanwhile this "
                    f"runtime already supports {pq_interim} — enable it now as a "
                    f"post-quantum interim that provides real quantum resistance (a "
                    f"classical-only key exchange does not), and adopt {label} after "
                    f"upgrading to {verdict.min_version}+."
                )
            else:
                note = (
                    f"{canonical_name} is quantum-vulnerable. Its post-quantum "
                    f"replacement — {label} — requires {verdict.runtime_display} "
                    f"{verdict.min_version}+ (detected {rt_version}); plan that upgrade. "
                    f"Interim: keep {interim}, which is classically strong but has no "
                    f"post-quantum resistance."
                )
            status = STATUS_PREREQUISITE
        elif fallback:
            note = (
                f"Migrating {canonical_name} → {label} would need "
                f"{verdict.runtime_display} {verdict.min_version}+ (detected "
                f"{rt_version}); instead you can apply {fallback}, which is achievable "
                f"on this runtime with no upgrade."
            )
            status = STATUS_VALIDATED
        else:
            note = (
                f"The detected {verdict.runtime_display} {rt_version} does not support "
                f"{label} ({feature} requires {verdict.runtime_display} "
                f"{verdict.min_version}+). Upgrade to {verdict.min_version}+ and then "
                f"apply it, or restrict to the strongest option this runtime already "
                f"supports."
            )
            status = STATUS_PREREQUISITE
    else:
        feature_absent = "is not tracked for" in (verdict.reason or "")
        # Unknown/unparseable runtime, but the target is a capability every current
        # crypto library has (SHA-256 / AES-GCM / TLS 1.2): decide, don't punt. This
        # keeps the tool useful on infrastructure it has never seen, while staying
        # honest for version-gated or post-quantum targets (handled below).
        if feature in _UNIVERSAL_FEATURES and not interim:
            where = f" (detected {verdict.runtime_display} {rt_version})" if rt_name else ""
            note = (
                f"The recommended replacement for {canonical_name} — {label} — is "
                f"present in essentially every current cryptographic library{where}, so "
                f"it can be applied directly. Verify only on a legacy or exotic stack."
            )
            status = STATUS_VALIDATED
        # The runtime IS known but does not list this capability at ANY version
        # (e.g. ML-DSA signatures on Go/OpenSSH/JDK, which have no PQ signature in
        # their stdlib yet). That is a genuine prerequisite ("adopt it once the
        # runtime ships it"), not an "unverifiable" result — surface it as such.
        elif interim and feature_absent:
            note = (
                f"{canonical_name} is quantum-vulnerable. Its post-quantum "
                f"replacement — {label} — is not yet available in "
                f"{verdict.runtime_display} (detected {rt_version}). Keep {interim} as "
                f"a classical interim (no post-quantum resistance) and adopt it once "
                f"{verdict.runtime_display} ships support."
            )
            status = STATUS_PREREQUISITE
        elif interim:
            note = (
                f"{canonical_name} is quantum-vulnerable; the recommended post-quantum "
                f"replacement is {label}, but support could not be confirmed on the "
                f"detected {verdict.runtime_display} ({verdict.reason}). The classical "
                f"interim {interim} has no post-quantum resistance."
            )
            status = STATUS_UNKNOWN
        elif fallback:
            note = (
                f"Migrating {canonical_name} → {fallback} is achievable on this runtime "
                f"with no upgrade (could not auto-confirm {label} support)."
            )
            status = STATUS_VALIDATED
        else:
            note = (
                f"Recommended replacement is {label}; could not confirm "
                f"{feature} support on this runtime ({verdict.reason})."
            )
            status = STATUS_UNKNOWN

    return RemediationAssessment(
        status=status,
        canonical_name=canonical_name,
        recommended_label=label,
        recommended_feature=feature,
        runtime=rt_name,
        runtime_version=rt_version,
        min_version=verdict.min_version,
        note=note,
    )
