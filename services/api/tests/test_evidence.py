"""Evidence subsystem: the five-tier ladder and the per-finding integrity manifest."""
from __future__ import annotations

from redteam.evidence import TIERS, evidence_tier, tier_label
from redteam.evidence.verify import manifest_hash


def _f(**kw):
    base = {"verification": "suspected", "type_key": "x", "evidence": []}
    base.update(kw)
    return base


def test_five_tiers_exist_and_are_ordered() -> None:
    assert TIERS == ("suspected_vulnerability", "observed_exposure", "validated_vulnerability",
                     "confirmed_synthetic_access", "confirmed_business_impact")
    assert tier_label("validated_vulnerability") == "Validated"


def test_suspected_and_observed() -> None:
    assert evidence_tier(_f(verification="suspected")) == "suspected_vulnerability"
    assert evidence_tier(_f(verification="unverified")) == "suspected_vulnerability"
    # A configuration weakness / suspected exposure with no blob is an observed exposure, not a vuln.
    assert evidence_tier(_f(verification="suspected", exposure_class="suspected_exposure")) == "observed_exposure"
    assert evidence_tier(_f(verification="validated", exposure_class="configuration_weakness")) == "observed_exposure"


def test_validated_requires_evidence() -> None:
    assert evidence_tier(_f(verification="validated", evidence=[{"kind": "http_exchange"}])) == "validated_vulnerability"
    # validated with no evidence falls back to observed_exposure (directly observed), never higher.
    assert evidence_tier(_f(verification="validated")) == "observed_exposure"


def test_confirmed_never_outranks_validated_without_evidence() -> None:
    # "confirmed" claimed by a scanner but with no evidence must not reach a confirmed tier.
    f = _f(verification="confirmed", type_key="broken_object_level_authorization", evidence=[])
    assert evidence_tier(f) == "suspected_vulnerability"


def test_confirmed_synthetic_access_and_business_impact() -> None:
    synth = _f(verification="confirmed", type_key="broken_object_level_authorization",
               exposure_class="verified_synthetic_data_access", evidence=[{"kind": "canary_check"}])
    assert evidence_tier(synth) == "confirmed_synthetic_access"
    # business_impact is NOT a signal (ingest always fills it); only an evidence-derived verified_impact promotes.
    assert evidence_tier({**synth, "business_impact": "generic catalog impact text"}) == "confirmed_synthetic_access"
    impact = {**synth, "verified_impact": "read 3 synthetic customer invoices across tenants"}
    assert evidence_tier(impact) == "confirmed_business_impact"
    nested = _f(verification="confirmed", type_key="broken_function_level_authorization",
                exposure_class="verified_synthetic_data_access",
                evidence=[{"kind": "canary_check", "data": {"verified_impact": "executed admin-only function"}}])
    assert evidence_tier(nested) == "confirmed_business_impact"
    # A confirmed finding that is NOT a synthetic-access type stays at validated.
    other = _f(verification="confirmed", type_key="security_header_missing", evidence=[{"kind": "http_exchange"}])
    assert evidence_tier(other) == "validated_vulnerability"


def test_tier_accepts_objects_with_attributes() -> None:
    class F:
        verification = "validated"
        exposure_class = None
        type_key = "x"
        evidence_count = 2
    assert evidence_tier(F()) == "validated_vulnerability"


def test_manifest_hash_is_order_independent_and_sensitive_to_change() -> None:
    a = [{"kind": "http_exchange", "sha256": "aa", "size_bytes": 10, "storage_key": "k1"},
         {"kind": "tool_output", "sha256": "bb", "size_bytes": 20, "storage_key": "k2"}]
    b = list(reversed(a))
    assert manifest_hash(a) == manifest_hash(b)
    changed = [{**a[0], "sha256": "cc"}, a[1]]
    assert manifest_hash(changed) != manifest_hash(a)
