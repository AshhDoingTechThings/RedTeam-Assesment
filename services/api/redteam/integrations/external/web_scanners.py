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


class NucleiAdapter(CliAdapter):
    binary = "nuclei"
    version_args = ("-version",)
    metadata = ToolMetadata(
        name="nuclei", display_name="Nuclei", categories=("web.dast_active",), target_types=("web_application", "api"),
        modes=(Mode.intrusive,), timeout_seconds=1800, builtin=False, output_format="jsonl",
        limits=ResourceLimits(cpu_seconds=1800, memory_mb=2048),
        documentation="Runs pinned templates with `-jsonl -no-interactsh -disable-update-check`, rate limited to the "
                      "scope policy, excluding dos/fuzz/brute-force tags.",
        install_hint="https://github.com/projectdiscovery/nuclei/releases (templates pinned in scanner image).",
    )

    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        ctx.guard.check_url(request.target)
        snap = ctx.guard.snapshot
        argv = [self.binary, "-u", request.target, "-jsonl", "-silent", "-no-color", "-no-interactsh",
                "-disable-update-check", "-rl", str(max(1, int(snap.max_requests_per_second))),
                "-c", str(max(1, snap.max_concurrency)), "-timeout", "10", "-retries", "1",
                "-severity", ",".join(request.params.get("severity", ["medium", "high", "critical"])),
                "-etags", "dos,fuzz,brute-force,intrusive", "-no-mhe"]
        if request.params.get("tags"):
            argv += ["-tags", ",".join(request.params["tags"])]
        # Templates are baked into the scanner image under RT_NUCLEI_HOME; otherwise HOME is the per-run sandbox dir.
        nuclei_home = os.environ.get("RT_NUCLEI_HOME")
        res = self.execute(argv, request, ctx, env={"HOME": nuclei_home} if nuclei_home else None)
        findings = [f for f in parse_nuclei(res.stdout, request.asset.get("id"), request.category)
                    if ctx.guard.is_in_scope(f.endpoint) or not f.endpoint.startswith("http")]
        return ToolResult(findings=findings, raw_output=res.stdout, stats={"results": len(findings)})


# ---------------------------------------------------------------- OWASP ZAP (daemon API)
ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
ZAP_CONF = {"0": "low", "1": "low", "2": "medium", "3": "high", "4": "high"}


def parse_zap_alerts(alerts: list[dict[str, Any]], asset_id: str | None, category: str) -> list[NormalizedFinding]:
    out = []
    for a in alerts[:3000]:
        cwe = str(a.get("cweid") or "")
        out.append(NormalizedFinding(
            type_key="dast_alert", title=str(a.get("alert") or a.get("name"))[:200], category=category,
            asset_id=asset_id, endpoint=f"{a.get('method', 'GET')} {a.get('url', '')}"[:500],
            component=str(a.get("param") or ""), description=str(a.get("description") or "")[:1500],
            verification="suspected", confidence=ZAP_CONF.get(str(a.get("confidence")), "low"),
            severity=ZAP_RISK.get(str(a.get("riskcode")), "low"),
            cwe=f"CWE-{cwe}" if cwe and cwe not in ("0", "-1") else None,
            references=[r for r in str(a.get("reference") or "").split("\n") if r][:5],
            remediation=str(a.get("solution") or "") or None,
            evidence=[EvidenceItem("tool_output", {"plugin": a.get("pluginId"), "url": a.get("url"),
                                                   "param": a.get("param"), "evidence": str(a.get("evidence", ""))[:200]})],
            reproduction=[f"ZAP rule {a.get('pluginId')} against {a.get('url')}"],
            dedupe_key=f"{a.get('pluginId')}:{a.get('url')}:{a.get('param')}"))
    return out
