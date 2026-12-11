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
from redteam.policy.modes import AssessmentMode, cap_exposure_class, cap_verification, parse_mode, policy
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


def fingerprint(project_id: uuid.UUID, f: dict[str, Any], mode: str | None = None) -> str:
    """Stable identity of a finding across runs. Origin-scoped findings (site-wide configuration weaknesses) are
    keyed by scheme://host:port so the same missing header on ten pages is one finding with ten affected URLs.

    Black Box findings live in their own identity space: an authorized assessment of the same asset never merges
    into (and so never upgrades the verification of) a finding observed passively, and vice versa. Full findings
    keep the original key so findings recorded before operating modes existed still de-duplicate."""
    where = _origin(f.get("endpoint", "")) if f.get("dedupe_scope") == "origin" else _norm_endpoint(f.get("endpoint", ""))
    parts = [str(project_id), f["type_key"], str(f.get("asset_id") or ""), where, f.get("dedupe_key", "")]
    if parse_mode(mode) == AssessmentMode.external_black_box:
        parts.append(AssessmentMode.external_black_box.value)
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def apply_mode(mode: str | None, f: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
    """Mode rules applied to every incoming finding, whatever the scanner claimed. Returns (finding or None to
    drop, notes)."""
    notes: list[str] = []
    p = policy(mode)
    if p.allowed_categories is not None and f.get("category") not in p.allowed_categories:
        return None, [f"dropped: category {f.get('category')!r} is not permitted in {p.label} mode"]
    verification = cap_verification(mode, f.get("verification") or "suspected")
    if verification != f.get("verification"):
        notes.append(f"capped at {verification}: {p.label} mode cannot confirm exploitation")
    exposure = cap_exposure_class(mode, f.get("exposure_class"))
    if exposure != f.get("exposure_class"):
        notes.append(f"exposure class {f.get('exposure_class')} not permitted in {p.label} mode: recorded as "
                     f"{exposure}")
    return {**f, "verification": verification, "exposure_class": exposure}, notes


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


def ingest_result(db: Session, *, assessment: Assessment, scan_run: ScanRun, result: dict[str, Any],
                  assets: dict[str, Asset]) -> list[Finding]:
    stored: list[Finding] = []
    tool_version = result.get("tool_version", "")
    now = utcnow()
    mode = assessment.assessment_mode
    for raw in result.get("findings", []):
        verification, confidence, notes = verification_gate(raw)
        moded, mode_notes = apply_mode(mode, {**raw, "verification": verification, "confidence": confidence})
        if moded is None:
            scan_run.stats = {**(scan_run.stats or {}), "mode_dropped": [*(scan_run.stats or {}).get(
                "mode_dropped", []), *mode_notes][:20]}
            continue
        raw, notes = moded, notes + mode_notes
        verification = raw["verification"]
        if verification == "suspected" and confidence == "high":
            confidence = "medium"
        raw["confidence"] = confidence
        asset = assets.get(str(raw.get("asset_id"))) if raw.get("asset_id") else None
        criticality = asset.criticality.value if asset else "medium"
        severity, vector, cvss, risk = score(raw, criticality)
        ft = get_type(raw["type_key"])
        fp = fingerprint(assessment.project_id, raw, mode)
        observed_at = str(raw.get("endpoint", ""))[:1000]
        if raw.get("dedupe_scope") == "origin":
            raw = {**raw, "endpoint": _origin(observed_at)}
        existing = db.execute(select(Finding).where(Finding.project_id == assessment.project_id,
                                                    Finding.fingerprint == fp)).scalar_one_or_none()
        impact = ft.impact + (f" Asset criticality: {criticality}." if asset else "")
        keep = tuple(str(e.get("data", {}).get("canary", {}).get("marker", "")) for e in raw.get("evidence", [])
                     if isinstance(e.get("data"), dict) and e["data"].get("canary"))
        if existing is None:
            finding = Finding(
                org_id=assessment.org_id, project_id=assessment.project_id, assessment_id=assessment.id,
                assessment_mode=parse_mode(mode).value, knowledge_mode=assessment.knowledge_mode or "black_box",
                last_assessment_id=assessment.id, asset_id=asset.id if asset else None, scan_run_id=scan_run.id,
                fingerprint=fp, type_key=raw["type_key"], title=raw["title"][:300], category=raw["category"],
                description=raw.get("description", ""), endpoint=raw.get("endpoint", "")[:1000],
                affected_endpoints=[observed_at] if observed_at else [],
                component=raw.get("component", "")[:300], cwe=raw.get("cwe") or ft.cwe,
                references=list(dict.fromkeys(list(ft.refs) + [r for r in raw.get("references", []) if r]))[:10],
                severity=Severity(severity), cvss_vector=vector, cvss_score=cvss, business_impact=impact,
                risk_score=risk, confidence=Confidence(confidence), verification=FindingVerification(verification),
                exposure_class=ExposureClass(raw["exposure_class"]) if raw.get("exposure_class") else None,
                testing_identity=raw.get("testing_identity", ""),
                expected_permission=raw.get("expected_permission", ""),
                observed_permission=raw.get("observed_permission", ""), reproduction=raw.get("reproduction", []),
                remediation=raw.get("remediation") or ft.remediation, tool_name=scan_run.tool_name,
                tool_version=tool_version, first_seen=now, last_seen=now,
                history=[{"at": now.isoformat(), "assessment": str(assessment.id), "event": "detected",
                          "verification": verification, "notes": notes}],
            )
            db.add(finding)
            db.flush()
        else:
            finding = existing
            if observed_at and observed_at not in (finding.affected_endpoints or []):
                finding.affected_endpoints = [*(finding.affected_endpoints or []), observed_at][-50:]
            same_run = finding.last_assessment_id == assessment.id and finding.status != FindingStatus.fixed
            if VERIFICATION_RANK[verification] > VERIFICATION_RANK.get(finding.verification.value, 0):
                finding.verification = FindingVerification(verification)
                finding.confidence = Confidence(confidence)
            if same_run:
                # Another URL of the same weakness within this assessment: recorded above, not a new occurrence.
                # Keep evidence for the first few affected URLs only (evidence minimisation).
                if len(finding.affected_endpoints) <= 3:
                    for item in raw.get("evidence", [])[:1]:
                        store_evidence(db, org_id=assessment.org_id, assessment_id=assessment.id,
                                       finding_id=finding.id, item=item, tool_name=scan_run.tool_name,
                                       tool_version=tool_version, keep=keep)
                stored.append(finding)
                continue
            event = "observed_again"
            if finding.status == FindingStatus.fixed:
                finding.status = FindingStatus.open
                event = "regression"
            finding.occurrences += 1
            finding.last_seen = now
            finding.last_assessment_id = assessment.id
            finding.scan_run_id = scan_run.id
            finding.severity, finding.cvss_vector, finding.cvss_score, finding.risk_score = (
                Severity(severity), vector, cvss, risk)
            finding.history = [*finding.history, {"at": now.isoformat(), "assessment": str(assessment.id),
                                                  "event": event, "verification": verification, "notes": notes}][-50:]
        for item in raw.get("evidence", []):
            store_evidence(db, org_id=assessment.org_id, assessment_id=assessment.id, finding_id=finding.id,
                           item=item, tool_name=scan_run.tool_name, tool_version=tool_version, keep=keep)
        stored.append(finding)
    for item in result.get("artifacts", []):
        store_evidence(db, org_id=assessment.org_id, assessment_id=assessment.id, finding_id=None, item=item,
                       tool_name=scan_run.tool_name, tool_version=tool_version)
    return stored
