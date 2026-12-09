"""Reconnaissance engine: bounded, same-scope crawl plus well-known metadata and API specification discovery."""
from __future__ import annotations

import json
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    SurfaceObservation,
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

API_SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json",
                  "/swagger/v1/swagger.json", "/.well-known/openapi.json")
WELL_KNOWN = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|mp3|pdf|zip|gz|css|map)$", re.I)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, str]] = []
        self.generator = ""
        self.scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": (a.get("method") or "GET").upper()})
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")[:120]
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and a.get("href") and "alternate" in a.get("rel", ""):
            self.links.append(a["href"])


class DiscoveryEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-discovery", display_name="Reconnaissance crawler", categories=("recon.discovery",),
        target_types=("web_application", "api"), modes=(Mode.passive,), timeout_seconds=900,
        documentation="Bounded same-scope crawl (default 40 pages, depth 3), robots.txt, sitemap.xml, "
                      "security.txt and OpenAPI/Swagger discovery. Every URL is scope-checked before it is "
                      "requested; out-of-scope links are recorded but never fetched.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        base = request.target.rstrip("/") + "/"
        max_pages = int(request.params.get("max_pages", 40))
        max_depth = int(request.params.get("max_depth", 3))
        result = ToolResult()
        seen: set[str] = set()
        out_of_scope: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(base, 0)])
        techs: dict[str, str] = {}
        with ctx.http() as http:
            try:
                # Well-known metadata
                for path in WELL_KNOWN:
                    url = urljoin(base, path.lstrip("/"))
                    if not ctx.guard.is_in_scope(url):
                        continue
                    ex = http.get(url)
                    if ex.status == 200 and ex.body:
                        result.surface.append(SurfaceObservation("route", urlsplit(url).path, "GET",
                                                                 {"status": 200, "source": "well-known"}))
                        if path == "/robots.txt":
                            for line in ex.text.splitlines()[:200]:
                                m = re.match(r"(?i)\s*(dis)?allow:\s*(\S+)", line)
                                if m and m.group(2) not in ("/", "*"):
                                    queue.append((urljoin(base, m.group(2).lstrip("/").replace("*", "")), 1))
                        if path == "/sitemap.xml":
                            for loc in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", ex.text)[:100]:
                                queue.append((loc, 1))
                # API specifications
                for path in request.params.get("api_spec_paths", API_SPEC_PATHS):
                    url = urljoin(base, path.lstrip("/"))
                    if not ctx.guard.is_in_scope(url):
                        continue
                    ex = http.get(url, headers={"Accept": "application/json"})
                    spec = _parse_spec(ex)
                    if spec is not None:
                        ops = _spec_operations(spec)
                        result.surface.append(SurfaceObservation(
                            "api_spec", urlsplit(url).path, "GET",
                            {"title": str(spec.get("info", {}).get("title", ""))[:200],
                             "version": str(spec.get("openapi") or spec.get("swagger") or ""),
                             "operations": len(ops), "spec_url": url}))
                        for op in ops:
                            result.surface.append(SurfaceObservation("api_operation", op["path"], op["method"], op))
                        result.findings.append(NormalizedFinding(
                            type_key="api_spec_public", title="API specification publicly accessible",
                            category="recon.discovery", asset_id=request.asset.get("id"), endpoint=url,
                            description=f"An OpenAPI document describing {len(ops)} operations is served "
                                        "without authentication.",
                            verification="validated", confidence="high",
                            evidence=[EvidenceItem("http_exchange",
                                                   ex.to_evidence(secrets=ctx.all_secret_values(), body_limit=600))],
                            reproduction=[f"GET {url} without credentials", "Observe HTTP 200 with an OpenAPI "
                                                                             "document"],
                            dedupe_key=urlsplit(url).path))
                        break
                # Crawl
                pages = 0
                while queue and pages < max_pages:
                    url, depth = queue.popleft()
                    url = urldefrag(url)[0]
                    if url in seen or SKIP_EXT.search(urlsplit(url).path):
                        continue
                    seen.add(url)
                    if not ctx.guard.is_in_scope(url):
                        out_of_scope.add(url)
                        continue
                    try:
                        ex = http.get(url, headers={"Accept": "text/html,application/json;q=0.9,*/*;q=0.5"})
                    except ScopeViolation as exc:
                        result.notes.append(f"blocked {url}: {exc.reason}")
                        continue
                    pages += 1
                    for h in TECH_HEADERS:
                        v = ex.header(h)
                        if v:
                            techs[h] = v[:120]
                    result.surface.append(SurfaceObservation(
                        "route", urlsplit(url).path or "/", "GET",
                        {"status": ex.status, "content_type": (ex.header("content-type") or "")[:80],
                         "depth": depth}))
                    ctype = ex.header("content-type") or ""
                    if "html" not in ctype or depth >= max_depth:
                        continue
                    parser = _LinkParser()
                    try:
                        parser.feed(ex.text[:500_000])
                    except Exception:  # noqa: S112 - malformed target HTML is untrusted input; skip the page
                        continue
                    if parser.generator:
                        techs["generator"] = parser.generator
                    for form in parser.forms[:20]:
                        action = urljoin(ex.final_url, form["action"] or ex.final_url)
                        result.surface.append(SurfaceObservation("form", urlsplit(action).path, form["method"],
                                                                 {"page": urlsplit(url).path}))
                    for link in parser.links[:300]:
                        nxt = urldefrag(urljoin(ex.final_url, link))[0]
                        if urlsplit(nxt).scheme in ("http", "https") and nxt not in seen:
                            queue.append((nxt, depth + 1))
            except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
                result.status = "partial"
                result.notes.append(f"stopped early: {exc}")
            result.stats = {"requests": http.request_count, "pages_crawled": len(seen),
                            "out_of_scope_links": len(out_of_scope)}
        for k, v in techs.items():
            result.surface.append(SurfaceObservation("technology", f"{k}: {v}", "", {"source": k, "value": v}))
        if out_of_scope:
            result.notes.append(f"{len(out_of_scope)} out-of-scope links were recorded but not requested")
        return result


def _parse_spec(ex: HttpExchange) -> dict | None:
    if ex.status != 200 or not ex.body:
        return None
    try:
        data = json.loads(ex.body)
    except (ValueError, UnicodeDecodeError):
        return None
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict):
        return data
    return None


def _spec_operations(spec: dict) -> list[dict]:
    ops = []
    global_sec = spec.get("security")
    servers = spec.get("servers") or []
    base_path = ""
    if servers and isinstance(servers[0], dict):
        base_path = urlsplit(str(servers[0].get("url", ""))).path.rstrip("/")
    elif spec.get("basePath"):
        base_path = str(spec["basePath"]).rstrip("/")
    for path, item in list(spec.get("paths", {}).items())[:500]:
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            op = op if isinstance(op, dict) else {}
            security = op.get("security", global_sec)
            requires_auth = bool(security) and any(bool(s) for s in security)
            params = [p.get("name") for p in op.get("parameters", []) + item.get("parameters", [])
                      if isinstance(p, dict) and p.get("in") == "path"]
            ops.append({"path": base_path + path, "method": method.upper(), "requires_auth": requires_auth,
                        "security_declared": security is not None, "path_params": params,
                        "operation_id": str(op.get("operationId", ""))[:120],
                        "summary": str(op.get("summary", ""))[:200]})
    return ops
