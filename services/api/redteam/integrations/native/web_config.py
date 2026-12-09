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


class WebConfigEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-web-config", display_name="Web configuration analyzer",
        categories=("web.headers", "web.cors", "auth.session"), target_types=("web_application", "api"),
        modes=(Mode.passive, Mode.safe_active), timeout_seconds=300,
        documentation="Analyzes response headers and cookies of in-scope pages (anonymous and, for "
                      "auth.session, approved identities). CORS check sends one request with a non-routable "
                      "probe Origin and checks whether it is reflected with credentials.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        result = ToolResult()
        pages = [request.target, *list(request.params.get("extra_pages", []))[:5]]
        with ctx.http() as http:
            try:
                if request.category == "web.headers":
                    self._headers(request, ctx, http, pages, result)
                elif request.category == "web.cors":
                    self._cors(request, ctx, http, pages, result)
                elif request.category == "auth.session":
                    self._session(request, ctx, http, result)
            except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
                result.status = "partial"
                result.notes.append(f"stopped early: {exc}")
            result.stats = {"requests": http.request_count}
        return result

    # ------------------------------------------------------------------ headers
    def _finding(self, request: ToolRequest, ctx: ToolContext, ex: HttpExchange, type_key: str, title: str,
                 desc: str, *, verification: str = "validated", confidence: str = "high", key: str = "",
                 category: str | None = None, identity: str = "") -> NormalizedFinding:
        return NormalizedFinding(
            type_key=type_key, title=title, category=category or request.category,
            asset_id=request.asset.get("id"), endpoint=ex.final_url, description=desc,
            verification=verification, confidence=confidence, testing_identity=identity or ex.identity,
            evidence=[EvidenceItem("http_exchange", ex.to_evidence(secrets=ctx.all_secret_values(), body_limit=0))],
            reproduction=[f"{ex.method} {ex.final_url}", "Inspect the response headers"],
            dedupe_key=key or type_key, dedupe_scope="origin",
        )

    def _headers(self, request, ctx, http, pages, result: ToolResult) -> None:
        for page in pages:
            ex = http.get(page)
            is_https = ex.final_url.startswith("https://")
            csp = ex.header("content-security-policy") or ""
            checks = []
            if is_https and not ex.header("strict-transport-security"):
                result.findings.append(self._finding(request, ctx, ex, "missing_hsts",
                                                     "Strict-Transport-Security header missing",
                                                     "HTTPS responses do not include an HSTS policy."))
            else:
                checks.append("hsts")
            if not csp:
                result.findings.append(self._finding(request, ctx, ex, "missing_csp",
                                                     "Content-Security-Policy header missing",
                                                     "No Content-Security-Policy header is returned."))
            elif re.search(r"script-src[^;]*('unsafe-inline'|'unsafe-eval'|\s\*)", csp) or (
                    "script-src" not in csp and re.search(r"default-src[^;]*('unsafe-inline'|\s\*)", csp)):
                result.findings.append(self._finding(request, ctx, ex, "weak_csp",
                                                     "Content-Security-Policy allows unsafe sources",
                                                     f"The CSP permits unsafe script sources: {csp[:200]}"))
            else:
                checks.append("csp")
            if (ex.header("x-content-type-options") or "").lower() != "nosniff":
                result.findings.append(self._finding(request, ctx, ex, "missing_xcto",
                                                     "X-Content-Type-Options header missing",
                                                     "Responses are not marked nosniff."))
            else:
                checks.append("x-content-type-options")
            if not ex.header("x-frame-options") and "frame-ancestors" not in csp:
                result.findings.append(self._finding(request, ctx, ex, "missing_clickjacking_protection",
                                                     "No clickjacking protection",
                                                     "Neither X-Frame-Options nor CSP frame-ancestors is set."))
            else:
                checks.append("framing")
            if not ex.header("referrer-policy"):
                result.findings.append(self._finding(request, ctx, ex, "missing_referrer_policy",
                                                     "Referrer-Policy header missing",
                                                     "No Referrer-Policy header is returned."))
            server = ex.header("server") or ""
            if VERSION_RE.search(server):
                result.findings.append(self._finding(request, ctx, ex, "server_version_disclosure",
                                                     "Server software version disclosed",
                                                     f"The Server header discloses a version: {server[:80]}"))
            powered = ex.header("x-powered-by")
            if powered:
                result.findings.append(self._finding(request, ctx, ex, "x_powered_by_disclosure",
                                                     "Technology disclosed via X-Powered-By",
                                                     f"X-Powered-By: {powered[:80]}"))
            self._cookies(request, ctx, ex, result, category="web.headers")
            result.checks_passed.extend(f"{c} @ {urlsplit(page).path or '/'}" for c in checks)
        # Transport: does plain HTTP redirect to HTTPS? Only if the http:// URL is itself in scope.
        target = urlsplit(request.target)
        if target.scheme == "https":
            http_url = urlunsplit(("http", target.hostname or "", target.path or "/", "", ""))
            if ctx.guard.is_in_scope(http_url):
                try:
                    ex = http.get(http_url, follow_redirects=False)
                    loc = ex.header("location") or ""
                    if ex.status < 300 or (ex.status < 400 and not loc.startswith("https://")):
                        result.findings.append(self._finding(request, ctx, ex, "insecure_transport",
                                                             "Site reachable over HTTP without redirect to HTTPS",
                                                             "The HTTP endpoint serves content instead of "
                                                             "redirecting to HTTPS."))
                    else:
                        result.checks_passed.append("http->https redirect")
                except ScopeViolation as exc:
                    result.checks_not_run.append(f"http redirect check: {exc.reason}")
            else:
                result.checks_not_run.append("http->https redirect (http:// not in authorized scope)")

    def _cookies(self, request, ctx, ex: HttpExchange, result: ToolResult, *, category: str,
                 identity: str = "") -> None:
        is_https = ex.final_url.startswith("https://")
        for sc in ex.headers_all("set-cookie"):
            name, attrs = _cookie_attrs(sc)
            if not name:
                continue
            sev_hint = "session" if _is_session_cookie(name) else "cookie"
            if is_https and "secure" not in attrs:
                result.findings.append(self._finding(request, ctx, ex, "cookie_missing_secure",
                                                     f"Cookie '{name}' set without Secure attribute",
                                                     f"The {sev_hint} cookie '{name}' lacks the Secure flag.",
                                                     key=f"secure:{name}", category=category, identity=identity))
            if "httponly" not in attrs and _is_session_cookie(name):
                result.findings.append(self._finding(request, ctx, ex, "cookie_missing_httponly",
                                                     f"Cookie '{name}' set without HttpOnly attribute",
                                                     f"The session cookie '{name}' is readable by JavaScript.",
                                                     key=f"httponly:{name}", category=category, identity=identity))
            if "samesite" not in attrs:
                result.findings.append(self._finding(request, ctx, ex, "cookie_missing_samesite",
                                                     f"Cookie '{name}' set without SameSite attribute",
                                                     f"The cookie '{name}' has no explicit SameSite policy.",
                                                     key=f"samesite:{name}", category=category,
                                                     identity=identity, confidence="medium"))

    # ------------------------------------------------------------------ CORS
    def _cors(self, request, ctx, http, pages, result: ToolResult) -> None:
        for page in pages[:3]:
            ex = http.get(page, headers={"Origin": PROBE_ORIGIN})
            acao = ex.header("access-control-allow-origin") or ""
            acac = (ex.header("access-control-allow-credentials") or "").lower() == "true"
            if acao == PROBE_ORIGIN and acac:
                f = self._finding(request, ctx, ex, "cors_arbitrary_origin_credentials",
                                  "CORS trusts arbitrary origins with credentials",
                                  "The server reflected an arbitrary Origin and allowed credentials.")
                f.reproduction = [f"GET {page} with header 'Origin: {PROBE_ORIGIN}'",
                                  "Observe Access-Control-Allow-Origin echoing the origin and "
                                  "Access-Control-Allow-Credentials: true"]
                result.findings.append(f)
            elif acao == "*":
                result.findings.append(self._finding(request, ctx, ex, "cors_wildcard",
                                                     "CORS allows any origin (no credentials)",
                                                     "Access-Control-Allow-Origin is '*'."))
            else:
                result.checks_passed.append(f"cors @ {urlsplit(page).path or '/'}")

    # ------------------------------------------------------------------ sessions
    def _session(self, request, ctx: ToolContext, http, result: ToolResult) -> None:
        probe = request.params.get("protected_url") or request.target
        identities: list[IdentityMaterial] = [i for i in ctx.identities.values() if i.auth_type != "none"]
        if not identities:
            result.checks_not_run.append("session analysis: no authenticated test identity supplied")
            return
        anon = http.get(probe, follow_redirects=False)
        login_url = request.params.get("login_url")
        if login_url and ctx.guard.is_in_scope(login_url):
            login_page = http.get(login_url, follow_redirects=False)
            self._cookies(request, ctx, login_page, result, category="auth.session", identity="anonymous")
        for ident in identities:
            ex = http.get(probe, identity=ident, follow_redirects=False)
            self._cookies(request, ctx, ex, result, category="auth.session", identity=ident.label)
        if request.params.get("protected_url"):
            ex = http.get(probe, identity=identities[0], follow_redirects=False)
            if ex.status == 200 and anon.status == 200 and anon.body == ex.body and len(ex.body) > 0:
                # identical content served without auth: authentication not enforced on this route
                result.findings.append(NormalizedFinding(
                    type_key="protected_page_anonymous_access", title="Authenticated page reachable anonymously",
                    category="auth.session", asset_id=request.asset.get("id"), endpoint=probe,
                    description="The owner-designated protected URL returns the same content with and without "
                                "credentials.", verification="validated", confidence="medium",
                    testing_identity="anonymous", expected_permission="deny (owner-designated protected page)",
                    observed_permission=f"HTTP {anon.status}",
                    evidence=[EvidenceItem("http_exchange", anon.to_evidence(secrets=ctx.all_secret_values()))],
                    reproduction=[f"GET {probe} without credentials", "Observe HTTP 200 with protected content"],
                    dedupe_key="anon"))
            else:
                result.checks_passed.append(f"authentication enforced on {urlsplit(probe).path} "
                                            f"(anonymous HTTP {anon.status})")
        else:
            result.checks_not_run.append("anonymous access check: no protected_url configured")
