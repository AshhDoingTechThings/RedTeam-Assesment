"""API security engine: anonymous-access verification of documented operations and excessive data exposure.

Only safe, non-mutating GET operations without path parameters are called. Object-level authorization for
parameterized operations is tested through owner-registered canary resources (access_control engine)."""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.net.control import AssessmentCancelled, BudgetExhausted, TargetRateLimited
from redteam.net.http import HttpExchange
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

SENSITIVE_FIELD = re.compile(
    r"^(password|password_hash|passwd|pwd_hash|hash|salt|secret|api_?key|access_?token|refresh_?token|"
    r"session_?token|private_?key|ssn|social_security_number|credit_?card|card_?number|cvv|mfa_secret|"
    r"otp_secret|reset_token)$", re.I)


def _sensitive_keys(obj: Any, prefix: str = "", depth: int = 0, out: set[str] | None = None) -> set[str]:
    out = out if out is not None else set()
    if depth > 6 or len(out) > 30:
        return out
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:200]:
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(k, str) and SENSITIVE_FIELD.match(k) and v not in (None, "", [], {}):
                out.add(re.sub(r"\[\d+\]", "[]", path))
            _sensitive_keys(v, path, depth + 1, out)
    elif isinstance(obj, list):
        for v in obj[:20]:
            _sensitive_keys(v, prefix + "[]", depth + 1, out)
    return out


def _json(ex: HttpExchange) -> Any | None:
    if "json" not in (ex.header("content-type") or ""):
        return None
    try:
        return json.loads(ex.body)
    except (ValueError, UnicodeDecodeError):
        return None
