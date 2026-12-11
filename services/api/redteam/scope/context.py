"""The signed scope context an assessment runs under, whatever its operating mode.

* Authorized Full: the immutable authorization record the owner signed (``assessment.authorization_id``).
* External Black Box: a passive scope the server synthesized and signed when the assessment was created
  (``assessment.scope_context``), under its own HMAC purpose.

Every consumer (planner, policy engine, dispatcher, report builder) obtains its ScopeGuard here, so a guard is only
ever built from a verified signature, and the signed mode must match the mode stored on the assessment row."""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from redteam.db.models import Assessment, Authorization
from redteam.policy.modes import AssessmentMode, parse_mode
from redteam.scope.guard import (
    BLACK_BOX_SIGNATURE_PURPOSE,
    ScopeGuard,
    ScopeViolation,
    guard_from_record,
    snapshot_payload,
)
from redteam.security.crypto import sign


def authorization_payload(auth: Authorization) -> dict[str, Any]:
    return {"scope_snapshot": auth.scope_snapshot, "statement": auth.statement,
            "responsible": str(auth.responsible_user_id), "signature": auth.signature,
            "revoked": auth.revoked_at is not None}


def sign_black_box_context(snapshot: dict[str, Any], statement: str, responsible: str) -> dict[str, Any]:
    if snapshot.get("assessment_mode") != AssessmentMode.external_black_box.value:
        raise ValueError("a Black Box scope context must carry assessment_mode=external_black_box")
    return {"scope_snapshot": snapshot, "statement": statement, "responsible": responsible,
            "signature": sign(snapshot_payload(snapshot, statement, responsible), BLACK_BOX_SIGNATURE_PURPOSE),
            "revoked": False}


def assessment_payload(db: Session, a: Assessment) -> dict[str, Any]:
    """The signed record to hand to scanners. Raises ScopeViolation when it is missing."""
    mode = parse_mode(a.assessment_mode)
    if mode == AssessmentMode.external_black_box:
        if not a.scope_context:
            raise ScopeViolation("Black Box assessment has no signed scope context")
        return {**a.scope_context, "revoked": False}
    if a.authorization_id is None:
        raise ScopeViolation("Authorized Full assessment has no authorization record")
    auth = db.get(Authorization, a.authorization_id)
    if auth is None or auth.org_id != a.org_id:
        raise ScopeViolation("authorization record not found")
    return authorization_payload(auth)


def guard_for_payload(payload: dict[str, Any], expected_mode: str | None) -> ScopeGuard:
    guard = guard_from_record(payload["scope_snapshot"], payload["statement"], payload["responsible"],
                              payload["signature"], revoked=bool(payload.get("revoked")))
    if guard.snapshot.assessment_mode != parse_mode(expected_mode).value:
        raise ScopeViolation("assessment mode does not match its signed scope")
    return guard


def load_assessment_guard(db: Session, a: Assessment) -> tuple[ScopeGuard, dict[str, Any]]:
    payload = assessment_payload(db, a)
    return guard_for_payload(payload, a.assessment_mode), payload
