"""Web configuration engine: security headers, cookie attributes, transport security and CORS."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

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
from redteam.net.http import HttpExchange, IdentityMaterial
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

VERSION_RE = re.compile(r"\d+\.\d+")
PROBE_ORIGIN = "https://rt-origin-probe.invalid"


def _cookie_attrs(set_cookie: str) -> tuple[str, set[str]]:
    name = set_cookie.split("=", 1)[0].strip()
    attrs = {p.strip().split("=", 1)[0].lower() for p in set_cookie.split(";")[1:]}
    return name, attrs


def _is_session_cookie(name: str) -> bool:
    return bool(re.search(r"(sess|sid|auth|token|jwt|login|remember)", name, re.I))
