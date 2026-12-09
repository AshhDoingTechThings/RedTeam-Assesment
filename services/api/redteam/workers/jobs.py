"""Signed scanner job envelopes - the only interface between control plane and execution plane.

The control plane signs a job containing the authorization record (itself signed), the task, and test
credentials *sealed* with the scanner key. Scanner workers have no database access: they verify both
signatures, rebuild the scope guard from the record, re-check category/tool/mode, unseal credentials in
memory, run the adapter and return a serialized result. A forged or replayed-after-expiry job is refused."""
from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import asdict
from typing import Any

from redteam.config import get_settings
from redteam.integrations.base import EvidenceItem, ToolContext, ToolRequest, ToolResult
from redteam.integrations.registry import get_registry
from redteam.net.control import ControlChannel, RateController, RequestBudget
from redteam.net.http import IdentityMaterial
from redteam.policy.catalog import Mode, category
from redteam.scope.guard import ScopeViolation, guard_from_record
from redteam.security.crypto import canonical_json, decrypt, encrypt, sign, verify_signature

JOB_PURPOSE = "scanner-job"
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


def build_job(*, task_id: str, assessment_id: str, tool: str, category_key: str, mode: str, asset: dict[str, Any],
              target: str, params: dict[str, Any], authorization: dict[str, Any], budget: int,
              identities: list[dict[str, Any]], secrets: dict[str, str]) -> dict[str, Any]:
    job_id = str(uuid.uuid4())
    now = int(time.time())
    body = {
        "job_id": job_id, "task_id": task_id, "assessment_id": assessment_id, "tool": tool,
        "category": category_key, "mode": mode, "asset": asset, "target": target, "params": params,
        "authorization": authorization, "budget": budget, "issued_at": now,
        "expires_at": now + get_settings().scanner_job_ttl_seconds,
        "sealed": seal_credentials(identities, secrets, job_id),
    }
    return {"body": body, "signature": sign(canonical_json(body), JOB_PURPOSE)}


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
    body, signature = envelope.get("body"), envelope.get("signature", "")
    if not isinstance(body, dict) or not verify_signature(canonical_json(body), signature, JOB_PURPOSE):
        raise JobRejected("job signature invalid")
    if int(body["expires_at"]) < int(time.time()):
        raise JobRejected("job expired")
    auth = body["authorization"]
    try:
        guard = guard_from_record(auth["scope_snapshot"], auth["statement"], auth["responsible"], auth["signature"],
                                  revoked=bool(auth.get("revoked")))
        guard.check_active()
        guard.check_category(body["category"])
        guard.asset(body["asset"]["id"])
    except ScopeViolation as exc:
        return serialize_result(ToolResult(status="blocked", error=exc.reason))
    adapter = get_registry().get(body["tool"])
    cat = category(body["category"])
    mode = Mode(body["mode"])
    if body["category"] not in adapter.metadata.categories or mode not in adapter.metadata.modes:
        raise JobRejected("tool does not serve this category/mode")
    if cat.mode == Mode.intrusive and not body["params"].get("approval_id"):
        raise JobRejected("intrusive task without recorded approval")
    creds = unseal_credentials(body["sealed"], body["job_id"])
    identities = {i["identity_id"]: IdentityMaterial(**i) for i in creds["identities"]}
    snap = guard.snapshot
    control = ControlChannel()
    assessment_id = body["assessment_id"]

    def cancelled() -> bool:
        return control.is_cancelled(assessment_id)

    ctx = ToolContext(guard=guard, budget=RequestBudget(limit=int(body["budget"])),
                      rate=RateController(snap.max_requests_per_second, snap.max_concurrency, cancel_check=cancelled),
                      cancel_check=cancelled, identities=identities, secrets=creds["secrets"], transport=transport)
    request = ToolRequest(task_id=body["task_id"], assessment_id=assessment_id, tool=body["tool"],
                          category=body["category"], mode=mode, asset=body["asset"], target=body["target"],
                          params=body["params"])
    started = time.monotonic()
    try:
        result = adapter.run(request, ctx)
    except ScopeViolation as exc:
        result = ToolResult(status="blocked", error=exc.reason)
    except Exception as exc:
        result = ToolResult(status="failed", error=f"{type(exc).__name__}: {str(exc)[:300]}")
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
