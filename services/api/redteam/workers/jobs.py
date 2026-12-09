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
