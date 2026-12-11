"""Evidence verification subsystem.

The platform's evidence is produced and stored by the ingest pipeline (``redteam.findings.service``): every
``Evidence`` row is redacted, content-addressed (``sha256``) and kept in object storage. This package adds the
two reasoning layers the specification asks for on top of that store, as pure read-side helpers so the ingest
path does not have to change:

* :func:`evidence_tier` - the single five-level confidence ladder a finding sits on, derived only from what was
  actually proven (verification + exposure_class + evidence), never from a scanner's raw claim;
* :func:`evidence_manifest` / :func:`verify_manifest` - a per-finding integrity manifest hashing the stored
  evidence so a report or the operator console can show, and re-check, that evidence has not been altered.
"""
from redteam.evidence.tiers import (
    TIERS,
    EvidenceTier,
    evidence_tier,
    tier_label,
)
from redteam.evidence.verify import evidence_manifest, verify_manifest

__all__ = ["TIERS", "EvidenceTier", "evidence_manifest", "evidence_tier", "tier_label", "verify_manifest"]
