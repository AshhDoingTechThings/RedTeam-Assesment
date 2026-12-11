"""The five-level evidence ladder (spec section 5).

A finding occupies exactly one tier, strongest first:

1. ``confirmed_business_impact``   - a confirmed finding whose impact reaches a business consequence
                                     (data exfiltration of synthetic records, privilege escalation to admin, etc.).
2. ``confirmed_synthetic_access``  - unauthorized access to a synthetic/canary test resource was proven.
3. ``validated_vulnerability``     - reproduced by a controlled check (not merely reported by a scanner).
4. ``observed_exposure``           - something exposed was directly observed, but exploitability is unproven
                                     (e.g. a publicly linked sensitive resource, a configuration weakness).
5. ``suspected_vulnerability``     - an indicator only; unverified.

The mapping derives the tier from what was actually proven - ``verification``, ``exposure_class``, ``type_key``
and whether evidence is attached - and never promotes a "confirmed" claim that has no evidence above
``validated_vulnerability``. Scanner self-assertions are capped by the verification gate upstream; this is the
read-side classification used by reports, the attack-path graph and the operator console."""
from __future__ import annotations

from enum import StrEnum
from typing import Any


class EvidenceTier(StrEnum):
    suspected_vulnerability = "suspected_vulnerability"
    observed_exposure = "observed_exposure"
    validated_vulnerability = "validated_vulnerability"
    confirmed_synthetic_access = "confirmed_synthetic_access"
    confirmed_business_impact = "confirmed_business_impact"


TIERS: tuple[str, ...] = tuple(t.value for t in EvidenceTier)  # weakest -> strongest
_RANK = {t: i for i, t in enumerate(TIERS)}

_LABELS = {
    EvidenceTier.suspected_vulnerability: "Suspected",
    EvidenceTier.observed_exposure: "Observed exposure",
    EvidenceTier.validated_vulnerability: "Validated",
    EvidenceTier.confirmed_synthetic_access: "Confirmed (synthetic access)",
    EvidenceTier.confirmed_business_impact: "Confirmed (business impact)",
}

# type_keys whose confirmation means unauthorized access to a synthetic/canary resource.
_SYNTHETIC_ACCESS_TYPES = {
    "synthetic_data_exposure", "broken_object_level_authorization", "broken_function_level_authorization",
    "idor", "mass_assignment",
}
# exposure_class values that already encode the proven outcome.
_EXPOSURE_TIER = {
    "verified_synthetic_data_access": EvidenceTier.confirmed_synthetic_access,
    "confirmed_authorization_failure": EvidenceTier.confirmed_synthetic_access,
    "configuration_weakness": EvidenceTier.observed_exposure,
    "suspected_exposure": EvidenceTier.observed_exposure,
}


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    value = getattr(obj, name, default)
    return getattr(value, "value", value)  # unwrap StrEnum columns


def _has_evidence(finding: Any) -> bool:
    ev = _get(finding, "evidence")
    if ev:
        return True
    # Persisted findings carry evidence as related rows / counts rather than inline.
    return bool(_get(finding, "evidence_count") or _get(finding, "has_evidence"))


def _has_verified_impact(finding: Any) -> bool:
    """A business consequence was actually demonstrated.

    Keyed ONLY on an explicit, evidence-derived ``verified_impact`` string an engine wrote after proving impact
    (e.g. a cross-tenant canary record read, a BFLA function executed). It is deliberately NOT derived from
    ``business_impact``, which the ingest pipeline always populates with the generic catalog impact text, nor from
    severity. No current engine emits ``verified_impact``, so this returns False in the lab today - by design."""
    if str(_get(finding, "verified_impact", "") or "").strip():
        return True
    for item in (_get(finding, "evidence") or []):
        data = item.get("data") if isinstance(item, dict) else getattr(item, "data", None)
        if isinstance(data, dict) and str(data.get("verified_impact", "") or "").strip():
            return True
    return False


def evidence_tier(finding: Any) -> str:
    """Classify a finding (dict or ORM ``Finding``) into one :class:`EvidenceTier` value.

    ``finding`` needs ``verification`` and may provide ``exposure_class``, ``type_key``, an evidence-derived
    ``verified_impact`` and either inline ``evidence`` or an ``evidence_count``/``has_evidence`` flag. The result is
    the strongest tier the evidence genuinely supports."""
    verification = str(_get(finding, "verification", "suspected") or "suspected")
    exposure_class = _get(finding, "exposure_class")
    type_key = str(_get(finding, "type_key", "") or "")
    has_evidence = _has_evidence(finding)
    has_impact = _has_verified_impact(finding)
    mapped = _EXPOSURE_TIER.get(str(exposure_class)) if exposure_class else None

    synthetic = mapped == EvidenceTier.confirmed_synthetic_access or type_key in _SYNTHETIC_ACCESS_TYPES
    # A confirmed, evidence-backed finding that proved synthetic access: business impact only with verified_impact.
    if has_evidence and synthetic and (verification == "confirmed" or mapped == EvidenceTier.confirmed_synthetic_access):
        tier = EvidenceTier.confirmed_business_impact if has_impact else EvidenceTier.confirmed_synthetic_access
    elif has_evidence and verification in ("confirmed", "validated"):
        # Confirmed-but-not-synthetic, or validated: reproduced, but no proven access/impact.
        tier = EvidenceTier.validated_vulnerability
    elif mapped == EvidenceTier.observed_exposure or verification == "validated":
        # Observed/validated configuration facts that carry no stored blob are still directly observed exposures.
        tier = EvidenceTier.observed_exposure
    else:
        tier = EvidenceTier.suspected_vulnerability
    return tier.value


def tier_rank(tier: str) -> int:
    return _RANK.get(tier, 0)


def tier_label(tier: str) -> str:
    try:
        return _LABELS[EvidenceTier(tier)]
    except ValueError:
        return tier
