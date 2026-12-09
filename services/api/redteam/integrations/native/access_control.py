"""Access-control and data exposure verification with owner-controlled synthetic canary records.

1. (data.exposure) create the canary through the owner's create endpoint using the owner identity
2. confirm the owner can read it and the unique marker is present (otherwise the test is inconclusive)
3. request it as every other approved identity (and anonymously) and compare with the expected matrix
4. record minimal redacted evidence that keeps the marker so the result is verifiable
5. delete the canary through the owner's cleanup endpoint
No other records are ever requested, enumerated or stored."""
from __future__ import annotations

import json
from typing import Any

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
from redteam.net.http import ANONYMOUS, HttpExchange, IdentityMaterial
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation


def _json_path(data: Any, path: str) -> Any:
    cur = data
    for part in [p for p in path.split(".") if p]:
        if isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur[part]
        else:
            raise KeyError(path)
    return cur
