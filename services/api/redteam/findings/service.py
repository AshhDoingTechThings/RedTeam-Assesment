"""Finding normalization, evidence verification gate, risk scoring, de-duplication and evidence storage."""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.db.base import utcnow
from redteam.db.models import (
    Assessment,
    Asset,
    Confidence,
    Evidence,
    ExposureClass,
    Finding,
    FindingStatus,
    FindingVerification,
    ScanRun,
    Severity,
)
from redteam.knowledge.catalog import get_type
from redteam.knowledge.cvss import base_score, severity_for
from redteam.security.crypto import canonical_json
from redteam.security.redaction import redact_obj
from redteam.storage.objects import get_store

VERIFICATION_RANK = {"unverified": 0, "suspected": 1, "validated": 2, "confirmed": 3}
CRITICALITY_FACTOR = {"low": 0.6, "medium": 0.8, "high": 1.0, "critical": 1.2}
VERIFICATION_FACTOR = {"confirmed": 1.0, "validated": 0.9, "suspected": 0.6, "unverified": 0.3}
SEVERITY_FLOOR = {"info": 0.0, "low": 2.0, "medium": 5.0, "high": 7.5, "critical": 9.5}


def _norm_endpoint(endpoint: str) -> str:
    head, sep, rest = endpoint.partition(" ")
    if not (sep and head.isalpha() and head.isupper()):
        head, rest = "", endpoint
    method = head
    if rest.startswith("http"):
        p = urlsplit(rest)
        rest = f"{p.scheme}://{p.netloc}{p.path or '/'}"
    return f"{method} {rest}".strip()


def _origin(endpoint: str) -> str:
    rest = endpoint.partition(" ")[2] if " " in endpoint and endpoint.split(" ", 1)[0].isupper() else endpoint
    p = urlsplit(rest)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else _norm_endpoint(endpoint)


def fingerprint(project_id: uuid.UUID, f: dict[str, Any]) -> str:
    """Stable identity of a finding across runs. Origin-scoped findings (site-wide configuration weaknesses) are
    keyed by scheme://host:port so the same missing header on ten pages is one finding with ten affected URLs."""
    where = _origin(f.get("endpoint", "")) if f.get("dedupe_scope") == "origin" else _norm_endpoint(f.get("endpoint", ""))
    key = "|".join([str(project_id), f["type_key"], str(f.get("asset_id") or ""), where, f.get("dedupe_key", "")])
    return hashlib.sha256(key.encode()).hexdigest()


def verification_gate(f: dict[str, Any]) -> tuple[str, str, list[str]]:
    """Evidence Verification Agent rules - prevents unsupported claims.

    * confirmed/validated without evidence are downgraded;
    * external scanner output is 'suspected' unless the parser marked it validated;
    * suspected findings cannot carry high confidence."""
    notes: list[str] = []
    verification = f.get("verification") or "suspected"
    confidence = f.get("confidence") or "low"
    if verification not in VERIFICATION_RANK:
        verification = "suspected"
    if verification in ("confirmed", "validated") and not f.get("evidence"):
        notes.append(f"downgraded from {verification}: no evidence attached")
        verification = "suspected"
    if verification == "confirmed" and f.get("type_key") in ("synthetic_data_exposure",
                                                             "broken_object_level_authorization",
                                                             "broken_function_level_authorization"):
        ev = f["evidence"][0].get("data") or {}
        if not ev.get("marker_present"):
            notes.append("downgraded from confirmed: canary marker not present in evidence")
            verification = "suspected"
    if verification == "suspected" and confidence == "high":
        confidence = "medium"
    if verification == "unverified":
        confidence = "low"
    return verification, confidence, notes


def score(f: dict[str, Any], criticality: str) -> tuple[str, str, float, float]:
    ft = get_type(f["type_key"])
    vector = f.get("cvss_vector") or ft.vector
    try:
        cvss = base_score(vector)
    except (ValueError, KeyError):
        vector, cvss = ft.vector, base_score(ft.vector)
    severity = f.get("severity") or ft.severity_override or severity_for(cvss)
    if f.get("severity") and not f.get("cvss_vector"):
        cvss = max(cvss, SEVERITY_FLOOR.get(severity, 0.0)) if severity != "info" else 0.0
    ver = f.get("verification", "suspected")
    risk = round(min(10.0, max(cvss, SEVERITY_FLOOR.get(severity, 0)) * CRITICALITY_FACTOR.get(criticality, 0.8)
                     * VERIFICATION_FACTOR.get(ver, 0.6)), 2)
    return severity, vector, cvss, risk


def store_evidence(db: Session, *, org_id: uuid.UUID, assessment_id: uuid.UUID, finding_id: uuid.UUID | None,
                   item: dict[str, Any], tool_name: str, tool_version: str, keep: tuple[str, ...] = ()) -> Evidence:
    ev_id = uuid.uuid4()
    if item.get("blob"):
        payload = base64.b64decode(item["blob"])
        content_type = item.get("content_type", "application/octet-stream")
        preview = redact_obj(item.get("summary") or {})
    else:
        clean = redact_obj(item.get("data") or {}, keep=keep)
        payload = canonical_json(clean)
        content_type = "application/json"
        preview = _preview(clean)
    ext = "png" if content_type == "image/png" else "json"
    key = f"org/{org_id}/assessments/{assessment_id}/evidence/{ev_id}.{ext}"
    sha = get_store().put(key, payload)
    ev = Evidence(id=ev_id, org_id=org_id, finding_id=finding_id, assessment_id=assessment_id, kind=item["kind"],
                  storage_key=key, sha256=sha, size_bytes=len(payload), content_type=content_type, redacted=True,
                  preview=preview, tool_name=tool_name, tool_version=tool_version)
    db.add(ev)
    return ev


def _preview(data: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(data)
    if len(text) <= 3000:
        return data
    return {"truncated": True, "keys": list(data)[:20], "excerpt": text[:2500]}
