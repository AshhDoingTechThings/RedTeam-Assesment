"""Nuclei, OWASP ZAP and Playwright adapters.

These tools open their own connections, bypassing ScopedHttpClient. Controls applied instead:
* the target URL is scope-checked (including DNS) before launch;
* tools receive only in-scope URLs plus explicit host/path restrictions and rate limits;
* out-of-band interaction (interactsh) and update checks are disabled;
* scanner workers run on an egress-filtered network that denies private ranges (infrastructure/k8s);
* active/attack modes belong to the intrusive ``web.dast_active`` category and need human approval."""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from redteam.integrations.base import (
    EvidenceItem,
    HealthStatus,
    NormalizedFinding,
    ResourceLimits,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.integrations.external.cli import CliAdapter
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

NUCLEI_SEV = {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def parse_nuclei(raw: bytes, asset_id: str | None, category: str) -> list[NormalizedFinding]:
    out = []
    for line in (raw or b"").splitlines()[:5000]:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info", {})
        cls = info.get("classification") or {}
        cwe = (cls.get("cwe-id") or [None])[0] if isinstance(cls.get("cwe-id"), list) else None
        out.append(NormalizedFinding(
            type_key="template_match", title=str(info.get("name") or r.get("template-id"))[:200], category=category,
            asset_id=asset_id, endpoint=str(r.get("matched-at", ""))[:500], component=str(r.get("template-id")),
            description=str(info.get("description") or "")[:1500], verification="suspected", confidence="medium",
            severity=NUCLEI_SEV.get(str(info.get("severity", "")).lower(), "low"),
            cvss_vector=cls.get("cvss-metrics") if str(cls.get("cvss-metrics", "")).startswith("CVSS:3") else None,
            cwe=str(cwe).upper() if cwe else None, references=[str(x) for x in (info.get("reference") or [])][:5],
            evidence=[EvidenceItem("tool_output", {"template": r.get("template-id"), "matched_at": r.get("matched-at"),
                                                   "matcher": r.get("matcher-name"), "type": r.get("type")})],
            reproduction=[f"nuclei -id {r.get('template-id')} -u {r.get('host')}"],
            dedupe_key=f"{r.get('template-id')}:{r.get('matched-at')}"))
    return out
