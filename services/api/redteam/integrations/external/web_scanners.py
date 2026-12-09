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


class ZapAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="zap", display_name="OWASP ZAP", categories=("web.dast_passive", "web.dast_active"),
        target_types=("web_application", "api"), modes=(Mode.safe_active, Mode.intrusive), timeout_seconds=3600,
        builtin=False, output_format="json",
        documentation="Drives a ZAP daemon (RT_ZAP_API_URL, RT_ZAP_API_KEY): creates a context restricted to the "
                      "authorized hosts/paths, spiders, waits for passive scanning, and (web.dast_active only) runs "
                      "the active scanner. Alerts are normalized as suspected findings.",
        install_hint="docker compose --profile zap up -d zap  (zaproxy/zap-stable:2.16.1, pinned in docker-compose.yml).",
    )

    def __init__(self) -> None:
        self.base = os.environ.get("RT_ZAP_API_URL", "")
        self.key = os.environ.get("RT_ZAP_API_KEY", "")

    def _call(self, client: httpx.Client, path: str, **params: Any) -> dict[str, Any]:
        r = client.get(f"{self.base.rstrip('/')}/JSON/{path}/", params={**params, "apikey": self.key})
        r.raise_for_status()
        return r.json()

    def health_check(self) -> HealthStatus:
        if not self.base:
            return HealthStatus(available=False, status="not_installed",
                                detail="RT_ZAP_API_URL not configured. " + self.metadata.install_hint)
        try:
            with httpx.Client(timeout=5, trust_env=False) as c:
                v = self._call(c, "core/view/version")
            return HealthStatus(available=True, version=f"ZAP {v.get('version', '')}")
        except Exception as exc:
            return HealthStatus(available=False, status="error", detail=f"ZAP API unreachable: {type(exc).__name__}")

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        health = self.health_check()
        if not health.available:
            return ToolResult(status="failed", error=health.detail)
        try:
            ctx.guard.check_url(request.target)
        except ScopeViolation as exc:
            return ToolResult(status="blocked", error=exc.reason)
        snap = ctx.guard.snapshot
        ctx_name = f"rt-{request.task_id[:8]}"
        deadline = time.monotonic() + self.metadata.timeout_seconds
        with httpx.Client(timeout=30, trust_env=False) as c:
            self._call(c, "context/action/newContext", contextName=ctx_name)
            for h in snap.allowed_hosts:
                host_re = re.escape(h).replace(r"\*\.", r"([^./]+\.)+")
                for prefix in snap.allowed_path_prefixes:
                    self._call(c, "context/action/includeInContext", contextName=ctx_name,
                               regex=f"https?://{host_re}(:\\d+)?{re.escape(prefix.rstrip('/'))}.*")
            for ex in snap.excluded_paths:
                self._call(c, "context/action/excludeFromContext", contextName=ctx_name, regex=f".*{re.escape(ex)}.*")
            self._call(c, "spider/action/setOptionMaxDuration", Integer=5)
            scan_id = self._call(c, "spider/action/scan", url=request.target, contextName=ctx_name,
                                 subtreeOnly="true")["scan"]
            while int(self._call(c, "spider/view/status", scanId=scan_id)["status"]) < 100:
                if ctx.cancel_check() or time.monotonic() > deadline:
                    self._call(c, "spider/action/stop", scanId=scan_id)
                    return ToolResult(status="cancelled", error="cancelled or timed out")
                time.sleep(2)
            while int(self._call(c, "pscan/view/recordsToScan")["recordsToScan"]) > 0:
                if ctx.cancel_check() or time.monotonic() > deadline:
                    break
                time.sleep(2)
            if request.category == "web.dast_active":
                ascan = self._call(c, "ascan/action/scan", url=request.target, recurse="true",
                                   inScopeOnly="true", contextId=self._call(
                                       c, "context/view/context", contextName=ctx_name)["context"]["id"])["scan"]
                while int(self._call(c, "ascan/view/status", scanId=ascan)["status"]) < 100:
                    if ctx.cancel_check() or time.monotonic() > deadline:
                        self._call(c, "ascan/action/stop", scanId=ascan)
                        break
                    time.sleep(5)
            alerts = self._call(c, "core/view/alerts", baseurl=request.target, start=0, count=3000).get("alerts", [])
            self._call(c, "context/action/removeContext", contextName=ctx_name)
        findings = [f for f in parse_zap_alerts(alerts, request.asset.get("id"), request.category)
                    if ctx.guard.is_in_scope(f.endpoint.split(" ", 1)[-1])]
        return ToolResult(findings=findings, raw_output=json.dumps(alerts).encode(), tool_version=health.version,
                          stats={"alerts": len(alerts)})


# ---------------------------------------------------------------- Playwright evidence capture
class PlaywrightAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="playwright", display_name="Playwright browser capture", categories=("evidence.screenshot",),
        target_types=("web_application",), modes=(Mode.passive,), timeout_seconds=300, builtin=False,
        documentation="Headless Chromium screenshots of in-scope pages. Every browser request is intercepted and "
                      "aborted unless the scope guard allows it (third-party and internal requests are blocked).",
        install_hint="uv sync --extra browser && .venv/bin/playwright install chromium",
    )

    def health_check(self) -> HealthStatus:
        try:
            from importlib.metadata import version

            import playwright  # noqa: F401

            return HealthStatus(available=True, version=f"playwright {version('playwright')}")
        except ImportError:
            return HealthStatus(available=False, status="not_installed", detail=self.metadata.install_hint)

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        health = self.health_check()
        if not health.available:
            return ToolResult(status="failed", error=health.detail)
        from playwright.sync_api import sync_playwright

        result = ToolResult(tool_version=health.version)
        pages = [request.target, *list(request.params.get("pages", []))[:9]]
        blocked: list[str] = []

        def route(r):
            url = r.request.url
            try:
                ctx.guard.check_url(url)
                ctx.budget.consume()
                r.continue_()
            except Exception:
                blocked.append(urlsplit(url).netloc)
                r.abort()

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"] if os.geteuid() == 0 else [])
            try:
                page = browser.new_context(ignore_https_errors=False, service_workers="block").new_page()
                page.route("**/*", route)
                for url in pages:
                    if ctx.cancel_check():
                        result.status = "cancelled"
                        break
                    if not ctx.guard.is_in_scope(url):
                        continue
                    page.goto(url, wait_until="networkidle", timeout=30000)
                    png = page.screenshot(full_page=False)
                    result.artifacts.append(EvidenceItem("screenshot", blob=png, content_type="image/png",
                                                         summary={"url": url, "title": page.title()[:200]}))
            finally:
                browser.close()
        if blocked:
            result.notes.append(f"blocked {len(blocked)} out-of-scope browser requests "
                                f"({', '.join(sorted(set(blocked))[:5])})")
        return result
