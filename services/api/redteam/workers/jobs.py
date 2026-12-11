"""Signed scanner job envelopes - the only interface between control plane and execution plane.

Envelope format (version 2)::

    {"kid": "<key id>", "sig": "<Ed25519 signature over canonical(body)>",
     "body": {"v": 2, "kid", "engagement_id", "job_id", "nonce", "issued_at", "expires_at", "scope_digest",
              "task_id", "tool", "category", "mode", "asset", "target", "params", "budget",
              "authorization": {...signed authorization record...}, "sealed": "<credentials sealed for scanners>"}}

The control plane verifies the authorization record (HMAC, held only by the control plane) and then signs the
whole body with its Ed25519 private key. Scanner workers hold only Ed25519 *public* keys and no database access.
They refuse any envelope that is unsigned, signed by an unknown key, tampered with, expired, issued in the future,
longer-lived than the configured TTL, whose scope digest does not match its scope, or whose job id was already
used (replay protection shared across workers through Redis). Only then do they rebuild the scope guard, re-check
category/tool/mode, unseal credentials in memory, run the adapter and return a serialized result."""
from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import asdict
from typing import Any
from urllib.parse import urlsplit

from redteam.config import get_settings
from redteam.coord import replay_guard, target_leases
from redteam.integrations.base import EvidenceItem, ToolContext, ToolRequest, ToolResult
from redteam.integrations.registry import get_registry
from redteam.net.control import ControlChannel, RateController, RequestBudget
from redteam.net.http import IdentityMaterial
from redteam.policy.catalog import Mode, category
from redteam.policy.modes import (
    BLACK_BOX_FORBIDDEN_PARAMS,
    black_box_params,
    combination_problems,
    knowledge_violations,
)
from redteam.scope.guard import ScopeGuard, ScopeSnapshot, ScopeViolation, guard_from_record
from redteam.security import signing
from redteam.security.crypto import canonical_json, decrypt, encrypt, sha256_hex, token_urlsafe

ENVELOPE_VERSION = 2
CLOCK_SKEW_SECONDS = 60
SEAL_PURPOSE = "scanner-credentials"


class JobRejected(Exception):
    pass


def seal_credentials(identities: list[dict[str, Any]], secrets: dict[str, str], job_id: str) -> str:
    payload = canonical_json({"identities": identities, "secrets": secrets})
    blob = encrypt(payload, purpose=SEAL_PURPOSE, aad=job_id.encode(), root=get_settings().scanner_key_bytes)
    return base64.b64encode(blob).decode()


def unseal_credentials(sealed: str, job_id: str) -> dict[str, Any]:
    blob = base64.b64decode(sealed)
    return json.loads(decrypt(blob, purpose=SEAL_PURPOSE, aad=job_id.encode(), root=get_settings().scanner_key_bytes))


def scope_digest(authorization: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(authorization.get("scope_snapshot", {})))


def build_job(*, task_id: str, assessment_id: str, tool: str, category_key: str, mode: str, asset: dict[str, Any],
              target: str, params: dict[str, Any], authorization: dict[str, Any], budget: int,
              identities: list[dict[str, Any]], secrets: dict[str, str],
              knowledge_mode: str | None = None) -> dict[str, Any]:
    # The control plane never signs a job for an authorization record it cannot verify itself.
    try:
        guard = guard_from_record(authorization["scope_snapshot"], authorization["statement"],
                                  authorization["responsible"], authorization["signature"],
                                  revoked=bool(authorization.get("revoked")))
        # The operating mode is taken from the verified record, never from the caller.
        guard.check_task_mode(category=category_key, tool=tool, identity_count=len(identities), test_mode=mode)
        # Knowledge level: what internal information this job may carry. Callers that do not say get the lowest
        # level consistent with what they are sealing (the orchestrator always passes the assessment's).
        if knowledge_mode is None:
            knowledge_mode = "white_box" if secrets else "grey_box" if identities else "black_box"
        problems = combination_problems(guard.snapshot.assessment_mode, knowledge_mode) + knowledge_violations(
            knowledge_mode, category=category_key, identity_count=len(identities), secrets=bool(secrets))
        if problems:
            raise ScopeViolation("; ".join(problems))
    except (KeyError, ValueError, ScopeViolation) as exc:
        raise JobRejected(f"refusing to sign job: {exc}") from exc
    assessment_mode = guard.snapshot.assessment_mode
    if guard.is_black_box:
        if identities or secrets:
            raise JobRejected("refusing to sign job: credentials are never released in External Discovery mode")
        forbidden = sorted(k for k in params if k in BLACK_BOX_FORBIDDEN_PARAMS)
        if forbidden:
            raise JobRejected(f"refusing to sign job: parameters {', '.join(forbidden)} not permitted in "
                              "External Discovery mode")
        params = black_box_params(tool, params)
    signer = signing.job_signer()
    job_id = str(uuid.uuid4())
    now = int(time.time())
    body = {
        "v": ENVELOPE_VERSION, "kid": signer.key_id, "engagement_id": assessment_id, "job_id": job_id,
        "nonce": token_urlsafe(16), "issued_at": now, "expires_at": now + get_settings().scanner_job_ttl_seconds,
        "scope_digest": scope_digest(authorization),
        "task_id": task_id, "assessment_id": assessment_id, "assessment_mode": assessment_mode,
        "knowledge_mode": knowledge_mode, "tool": tool,
        "category": category_key, "mode": mode,
        "asset": asset, "target": target, "params": params, "authorization": authorization, "budget": budget,
        "sealed": seal_credentials(identities, secrets, job_id),
    }
    return {"kid": signer.key_id, "body": body, "sig": signer.sign(canonical_json(body))}


def verify_envelope(envelope: Any, *, now: float | None = None) -> dict[str, Any]:
    """Authenticate an envelope and return its body, or raise JobRejected. Does not consume the job id."""
    if not isinstance(envelope, dict):
        raise JobRejected("malformed envelope")
    body, sig, kid = envelope.get("body"), envelope.get("sig"), envelope.get("kid")
    if not isinstance(body, dict) or not isinstance(sig, str) or not isinstance(kid, str):
        raise JobRejected("malformed envelope")
    if kid not in signing.job_verify_keys():
        raise JobRejected("job signed with an unknown key id")
    if body.get("kid") != kid or not signing.verify(canonical_json(body), sig, kid):
        raise JobRejected("job signature invalid")
    if body.get("v") != ENVELOPE_VERSION:
        raise JobRejected("unsupported envelope version")
    now = time.time() if now is None else now
    issued, expires = int(body["issued_at"]), int(body["expires_at"])
    if expires < now:
        raise JobRejected("job expired")
    if issued > now + CLOCK_SKEW_SECONDS:
        raise JobRejected("job issued in the future")
    if expires - issued > get_settings().scanner_job_ttl_seconds + CLOCK_SKEW_SECONDS:
        raise JobRejected("job lifetime exceeds the allowed TTL")
    if body.get("scope_digest") != scope_digest(body.get("authorization") or {}):
        raise JobRejected("scope digest mismatch")
    if not body.get("job_id") or not body.get("nonce") or not body.get("engagement_id"):
        raise JobRejected("job id, nonce and engagement id are required")
    return body


def target_host(body: dict[str, Any]) -> str:
    """Key used for shared per-target limits: the target's host (or the asset identifier for non-URL targets)."""
    host = urlsplit(str(body.get("target", ""))).hostname
    return (host or str(body.get("asset", {}).get("identifier", "")) or "unknown").lower()


def _acquire_target_lease(target: str, limit: int, timeout_s: int, cancelled: Any, wait_s: float = 120.0) -> str | None:
    """Wait (cancellably) up to ``wait_s`` for one of the target's ``limit`` concurrent-job slots."""
    deadline = time.monotonic() + wait_s
    while True:
        token = target_leases.acquire(target, max(1, limit), ttl=timeout_s + 300)
        if token or time.monotonic() >= deadline or cancelled():
            return token
        time.sleep(1.0)


def serialize_result(r: ToolResult) -> dict[str, Any]:
    def ev(e: EvidenceItem) -> dict[str, Any]:
        d = asdict(e)
        d["blob"] = base64.b64encode(e.blob).decode() if e.blob else None
        return d

    d = asdict(r)
    d["raw_output"] = base64.b64encode(r.raw_output).decode() if r.raw_output else None
    d["findings"] = [{**asdict(f), "evidence": [ev(e) for e in f.evidence]} for f in r.findings]
    d["artifacts"] = [ev(a) for a in r.artifacts]
    return d


def execute_job(envelope: dict[str, Any], *, transport: Any = None) -> dict[str, Any]:
    body = verify_envelope(envelope)
    if not replay_guard.claim(f"{body['job_id']}:{body['nonce']}", float(body["expires_at"])):
        raise JobRejected("job replayed")
    auth = body["authorization"]
    try:
        # The record's own HMAC was checked by the control plane before signing; the Ed25519 envelope signature
        # and scope digest bind this exact snapshot, so scanners need no shared secret to trust it.
        guard = ScopeGuard(ScopeSnapshot.from_dict(auth["scope_snapshot"]), revoked=bool(auth.get("revoked")))
        guard.check_active()
        guard.check_category(body["category"])
        guard.asset(body["asset"]["id"])
        # Re-check the operating mode on the scanner: the signed body's mode must match the signed snapshot's.
        if body.get("assessment_mode", "authorized_full") != guard.snapshot.assessment_mode:
            raise ScopeViolation("job mode does not match the signed scope")
        guard.check_task_mode(category=body["category"], tool=body["tool"], test_mode=body["mode"])
        if guard.is_black_box and any(k in BLACK_BOX_FORBIDDEN_PARAMS for k in body["params"]):
            raise ScopeViolation("job parameters not permitted in External Discovery mode")
    except ScopeViolation as exc:
        return serialize_result(ToolResult(status="blocked", error=exc.reason))
    adapter = get_registry().get(body["tool"])
    cat = category(body["category"])
    mode = Mode(body["mode"])
    if body["category"] not in adapter.metadata.categories or mode not in adapter.metadata.modes:
        raise JobRejected("tool does not serve this category/mode")
    if cat.mode == Mode.intrusive and not body["params"].get("approval_id"):
        raise JobRejected("intrusive task without recorded approval")
    if body.get("knowledge_mode") not in ("black_box", "grey_box", "white_box"):
        raise JobRejected("job does not declare its knowledge mode")
    try:
        creds = unseal_credentials(body["sealed"], body["job_id"])
    except Exception as exc:  # wrong job binding or tampered ciphertext: never run with partial credentials
        raise JobRejected("sealed credentials could not be opened for this job") from exc
    if guard.is_black_box and (creds["identities"] or creds["secrets"]):
        raise JobRejected("credentials sealed into an External Discovery job")
    knowledge_problems = knowledge_violations(body["knowledge_mode"], category=body["category"],
                                              identity_count=len(creds["identities"]),
                                              secrets=bool(creds["secrets"]))
    if knowledge_problems:
        raise JobRejected("job carries more internal knowledge than its mode allows: " + "; ".join(knowledge_problems))
    identities = {i["identity_id"]: IdentityMaterial(**i) for i in creds["identities"]}
    snap = guard.snapshot
    control = ControlChannel()
    assessment_id = body["assessment_id"]

    def cancelled() -> bool:
        return control.is_cancelled(assessment_id)

    target_key = target_host(body)
    ctx = ToolContext(guard=guard, budget=RequestBudget(limit=int(body["budget"])),
                      rate=RateController(snap.max_requests_per_second, snap.max_concurrency, cancel_check=cancelled,
                                          shared_key=target_key),
                      cancel_check=cancelled, identities=identities, secrets=creds["secrets"], transport=transport)
    request = ToolRequest(task_id=body["task_id"], assessment_id=assessment_id, tool=body["tool"],
                          category=body["category"], mode=mode, asset=body["asset"], target=body["target"],
                          params=black_box_params(body["tool"], body["params"]) if guard.is_black_box
                          else body["params"])
    started = time.monotonic()
    lease = _acquire_target_lease(target_key, snap.max_concurrency, adapter.metadata.timeout_seconds, cancelled)
    if lease is None:
        result = ToolResult(status="failed", error=f"target {target_key} is at its concurrency limit "
                                                   f"({snap.max_concurrency}); job not started")
    else:
        try:
            result = adapter.run(request, ctx)
        except ScopeViolation as exc:
            result = ToolResult(status="blocked", error=exc.reason)
        except Exception as exc:
            result = ToolResult(status="failed", error=f"{type(exc).__name__}: {str(exc)[:300]}")
        finally:
            target_leases.release(target_key, lease)
    result.stats.setdefault("requests", ctx.budget.used)
    result.stats["budget_used"] = ctx.budget.used
    result.stats["throttle_events"] = ctx.rate.throttle_events
    result.stats["duration_s"] = round(time.monotonic() - started, 2)
    if not result.tool_version:
        result.tool_version = adapter.health_check().version
    out = serialize_result(result)
    # Final scrub: no credential value may leave the scanner, whatever an adapter did.
    text = json.dumps(out)
    for v in ctx.all_secret_values():
        if v and len(v) >= 4:
            text = text.replace(json.dumps(v)[1:-1], "[REDACTED]")
    return json.loads(text)
