"""Public attack-surface intelligence: the engine behind External Black Box mode (also usable in Full mode).

Everything here is something any visitor or public data source already exposes. The rules:

* target requests are ordinary GETs of public pages and the JavaScript they load, at most one TLS handshake,
  and HEAD requests (metadata only) for sensitive-looking resources that public pages themselves link to;
* paths listed in robots.txt are never requested; they are reported as advertised indicators;
* no credentials, no payloads, no guessing of hidden paths, no reading of exposed secrets: a credential-shaped
  string in public JavaScript is reported by location and type, and its value is never stored;
* certificate-transparency and advisory lookups go to public data sources (crt.sh, OSV), not to the target,
  and hostnames they reveal are recorded but never scanned - scope is never expanded automatically.

Findings are observations (``validated``: the configuration was directly observed) or indicators
(``suspected``: exposure is possible but was not, and must not be, confirmed without owner authorization)."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from redteam.config import get_settings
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
from redteam.integrations.native.discovery import _LinkParser, parse_robots, robots_blocked
from redteam.net.control import AssessmentCancelled, BudgetExhausted, TargetRateLimited
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

# Test hooks: tests inject transports/resolvers so no public service is contacted from the test suite.
INTEL_TRANSPORT: httpx.BaseTransport | None = None
DNS_RESOLVER: Any = None

MAX_PAGES = 5
MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 1_500_000
MULTI_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
                       "com.br", "com.mx", "co.in", "co.za", "com.sg", "com.tr", "com.cn"}
SENSITIVE = re.compile(
    r"(?i)(backup|\.sql(\.gz)?$|\.bak$|\.old$|\.orig$|dump|\.env$|/\.git(/|$)|/\.svn(/|$)|\.ht(access|passwd)$|"
    r"config\.(php|json|ya?ml|ini)$|\.(zip|tar|tgz|tar\.gz|7z|rar)$|database|\.db$|private|secret|credential|"
    r"passwd|\.pem$|\.key$|/admin(/|$)|phpmyadmin|/internal(/|$))")
CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("GitHub token", re.compile(r"\b(ghp|gho|ghs|ghu)_[0-9A-Za-z]{36}\b")),
    ("Slack token", re.compile(r"\bxox[abpors]-[0-9A-Za-z-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Generic secret assignment", re.compile(
        r"(?i)\b(api[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?token|password)\b\s*[:=]\s*"
        r"[\"'][^\"'\s]{12,}[\"']")),
)
BANNER = re.compile(r"/\*!?\s*([A-Za-z][\w.\- ]{1,40}?)\s+v?(\d+\.\d+(?:\.\d+)?)\b")
FILENAME_VERSION = re.compile(r"/([a-z][a-z0-9.\-]*?)[-.@](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js$", re.I)
JS_ENDPOINT = re.compile(r"[\"'`](/(?:api|v\d+|graphql|rest|internal)[^\"'`\s<>]{0,200})[\"'`]")
SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"]+)")
TECH_VERSION = re.compile(r"([A-Za-z][\w.\-]*)[/ ]v?(\d+\.\d+(?:\.\d+)?)")
NPM_PACKAGES = {"jquery", "express", "lodash", "angular", "react", "react-dom", "vue", "bootstrap", "moment",
                "handlebars", "axios", "next", "underscore", "backbone", "dompurify", "knockout", "ember-source"}
NPM_ALIASES = {"jquery ui": "jquery-ui", "angularjs": "angular", "ember": "ember-source"}


def _is_ip_or_local(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host == "localhost" or host.endswith(".localhost") or "." not in host


def registered_domain(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _intel_client() -> httpx.Client:
    return httpx.Client(transport=INTEL_TRANSPORT, timeout=20, trust_env=False, follow_redirects=False,
                        headers={"User-Agent": get_settings().outbound_user_agent, "Accept": "application/json"})


def _external_lookups() -> bool:
    return get_settings().public_intel_external_lookups


def _finding(request: ToolRequest, type_key: str, title: str, category: str, endpoint: str, description: str,
             evidence: dict[str, Any], *, verification: str = "validated", confidence: str = "high",
             exposure_class: str | None = None, dedupe_key: str = "", component: str = "",
             reproduction: list[str] | None = None, references: list[str] | None = None,
             origin_scoped: bool = False) -> NormalizedFinding:
    return NormalizedFinding(
        type_key=type_key, title=title, category=category, asset_id=request.asset.get("id"), endpoint=endpoint,
        description=description, verification=verification, confidence=confidence, exposure_class=exposure_class,
        evidence=[EvidenceItem("public_observation", evidence)], dedupe_key=dedupe_key, component=component,
        reproduction=reproduction or [], references=references or [],
        dedupe_scope="origin" if origin_scoped else "endpoint")


class PublicIntelEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-public-intel", display_name="Public attack-surface intelligence",
        categories=("public.dns", "public.tls", "public.ct", "public.js_assets", "public.exposure_indicators",
                    "intel.advisories"),
        target_types=("web_application", "api"), modes=(Mode.passive,), timeout_seconds=300,
        documentation="Public DNS and email-authentication records, one TLS handshake, certificate-transparency "
                      "hostnames (crt.sh; recorded, never scanned), public JavaScript analysis (credential "
                      "patterns reported without values), robots.txt/sitemap/link exposure indicators (robots "
                      "paths never requested; linked resources HEAD only) and OSV advisory correlation.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        handler = {
            "public.dns": self._dns, "public.tls": self._tls, "public.ct": self._ct,
            "public.js_assets": self._js_assets, "public.exposure_indicators": self._exposure,
            "intel.advisories": self._advisories,
        }[request.category]
        result = ToolResult()
        try:
            handler(request, ctx, result)
        except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
            result.status = "partial"
            result.notes.append(f"stopped early: {exc}")
        return result

    # ------------------------------------------------------------------ DNS
    def _dns(self, request: ToolRequest, ctx: ToolContext, result: ToolResult) -> None:
        import dns.exception
        import dns.resolver

        host = (urlsplit(request.target).hostname or "").lower()
        if _is_ip_or_local(host):
            result.checks_not_run.append("public DNS: the target is an IP address or local name")
            return
        resolver = DNS_RESOLVER or dns.resolver.Resolver()
        if hasattr(resolver, "lifetime"):
            resolver.lifetime = get_settings().dns_timeout_seconds
        domain = registered_domain(host)

        def lookup(name: str, rtype: str) -> list[str]:
            if ctx.cancel_check():
                raise AssessmentCancelled("assessment cancelled")
            try:
                return [r.to_text() for r in resolver.resolve(name, rtype)]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                return []
            except dns.exception.DNSException as exc:
                result.notes.append(f"DNS {rtype} {name}: {type(exc).__name__}")
                return []

        records: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "CNAME"):
            records[f"{host} {rtype}"] = lookup(host, rtype)
        for rtype in ("MX", "NS", "TXT", "CAA"):
            records[f"{domain} {rtype}"] = lookup(domain, rtype)
        records[f"_dmarc.{domain} TXT"] = lookup(f"_dmarc.{domain}", "TXT")
        for key, values in records.items():
            for v in values[:20]:
                result.surface.append(SurfaceObservation("dns_record", key, "", {"value": v[:300]}))
        endpoint = f"dns://{domain}"
        txt = " ".join(records[f"{domain} TXT"]).lower()
        dmarc = " ".join(records[f"_dmarc.{domain} TXT"]).lower()
        if records[f"{domain} MX"] and "v=spf1" not in txt:
            result.findings.append(_finding(request, "dns_missing_spf", "No SPF record published", "public.dns",
                                            endpoint, f"{domain} receives mail (MX present) but publishes no SPF "
                                            "record.", {"query": f"{domain} TXT", "answers": records[f"{domain} TXT"]},
                                            dedupe_key="spf", reproduction=[f"dig TXT {domain}"]))
        else:
            result.checks_passed.append("SPF record present (or domain receives no mail)")
        if "v=dmarc1" not in dmarc:
            result.findings.append(_finding(request, "dns_missing_dmarc", "No DMARC policy published", "public.dns",
                                            endpoint, f"No DMARC record at _dmarc.{domain}.",
                                            {"query": f"_dmarc.{domain} TXT", "answers": []}, dedupe_key="dmarc",
                                            reproduction=[f"dig TXT _dmarc.{domain}"]))
        elif re.search(r"\bp\s*=\s*none\b", dmarc):
            result.findings.append(_finding(request, "dns_dmarc_not_enforced", "DMARC policy does not enforce",
                                            "public.dns", endpoint, f"_dmarc.{domain} publishes p=none.",
                                            {"query": f"_dmarc.{domain} TXT", "answers": records[f"_dmarc.{domain} TXT"]},
                                            dedupe_key="dmarc", reproduction=[f"dig TXT _dmarc.{domain}"]))
        else:
            result.checks_passed.append("DMARC policy enforced")
        if not records[f"{domain} CAA"]:
            result.findings.append(_finding(request, "dns_missing_caa", "No CAA record published", "public.dns",
                                            endpoint, f"{domain} does not restrict which CAs may issue certificates.",
                                            {"query": f"{domain} CAA", "answers": []}, dedupe_key="caa"))
        else:
            result.checks_passed.append("CAA record present")
        result.stats["dns_queries"] = len(records)

    # ------------------------------------------------------------------ TLS
    def _tls(self, request: ToolRequest, ctx: ToolContext, result: ToolResult) -> None:
        parts = urlsplit(request.target)
        host = (parts.hostname or "").lower()
        if parts.scheme == "http":
            self._plain_http(request, ctx, result, host)
            return
        port = parts.port or 443
        try:
            resolved = ctx.guard.check_url(f"https://{host}:{port}/")
        except ScopeViolation as exc:
            result.checks_not_run.append(f"TLS handshake: {exc.reason}")
            return
        info = self._handshake_once(ctx, resolved.pinned if resolved else host, port, host)
        evidence = {"host": host, "port": port, **info}
        origin = f"https://{host}" + (f":{port}" if port != 443 else "")
        if info.get("error"):
            result.checks_not_run.append(f"TLS handshake failed: {info['error']}")
            return
        result.surface.append(SurfaceObservation("tls", origin, "", evidence))
        if info.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            result.findings.append(_finding(request, "tls_legacy_protocol", "Legacy TLS protocol negotiated",
                                            "public.tls", origin, f"The server negotiated {info['protocol']}.",
                                            evidence, dedupe_key="protocol", origin_scoped=True))
        else:
            result.checks_passed.append(f"modern protocol negotiated ({info.get('protocol')})")
        not_after = info.get("not_after")
        if not_after:
            days = (datetime.fromisoformat(not_after) - datetime.now(UTC)).days
            if days < 0:
                result.findings.append(_finding(request, "tls_certificate_expired", "TLS certificate expired",
                                                "public.tls", origin, f"The certificate expired on {not_after}.",
                                                evidence, dedupe_key="expiry", origin_scoped=True))
            elif days < 30:
                result.findings.append(_finding(request, "tls_certificate_expiring",
                                                "TLS certificate expires within 30 days", "public.tls", origin,
                                                f"The certificate expires on {not_after} ({days} days).", evidence,
                                                dedupe_key="expiry", origin_scoped=True))
            else:
                result.checks_passed.append(f"certificate valid for {days} more days")
        if not info.get("hostname_match", True):
            result.findings.append(_finding(request, "tls_hostname_mismatch",
                                            "TLS certificate does not match the hostname", "public.tls", origin,
                                            f"Certificate names {info.get('names', [])[:10]} do not cover {host}.",
                                            evidence, dedupe_key="hostname", origin_scoped=True))
        if info.get("trusted") is False:
            result.notes.append(f"certificate chain not trusted by the default store: {info.get('trust_error', '')}")

    @staticmethod
    def _handshake_once(ctx: ToolContext, ip: str, port: int, host: str) -> dict[str, Any]:
        ctx.budget.consume()
        ctx.rate.acquire()
        try:
            return _handshake(ip, port, host)
        finally:
            ctx.rate.release()

    def _plain_http(self, request: ToolRequest, ctx: ToolContext, result: ToolResult, host: str) -> None:
        """The target itself is an http:// URL: that is directly observed. Port 443 is probed only if in scope."""
        evidence: dict[str, Any] = {"target": request.target, "scheme": "http"}
        https_url = f"https://{host}/"
        if ctx.guard.is_in_scope(https_url):
            try:
                resolved = ctx.guard.check_url(https_url)
                info = self._handshake_once(ctx, resolved.pinned if resolved else host, 443, host)
                evidence["https_443"] = info.get("error") or f"answered ({info.get('protocol')})"
                if not info.get("error"):
                    result.checks_passed.append("HTTPS is also offered on port 443 (assess that origin directly)")
                    return
            except ScopeViolation as exc:
                evidence["https_443"] = f"not probed: {exc.reason}"
        else:
            evidence["https_443"] = "not probed: port 443 is outside the approved scope"
        result.findings.append(_finding(
            request, "tls_not_offered", "Site served over plain HTTP", "public.tls", _origin(request.target),
            f"The assessed origin {_origin(request.target)} is served over unencrypted HTTP "
            f"(HTTPS on 443: {evidence['https_443']}).", evidence, dedupe_key="tls", origin_scoped=True,
            reproduction=[f"Open {request.target}: the browser reports the connection is not secure"]))

    # ------------------------------------------------------------------ certificate transparency
    def _ct(self, request: ToolRequest, ctx: ToolContext, result: ToolResult) -> None:
        host = (urlsplit(request.target).hostname or "").lower()
        if _is_ip_or_local(host):
            result.checks_not_run.append("certificate transparency: the target is an IP address or local name")
            return
        if not _external_lookups():
            result.checks_not_run.append("certificate transparency: external lookups disabled "
                                         "(RT_PUBLIC_INTEL_EXTERNAL_LOOKUPS)")
            return
        domain = registered_domain(host)
        try:
            with _intel_client() as c:
                resp = c.get(f"{get_settings().ct_log_url.rstrip('/')}/?q={quote('%.' + domain)}&output=json")
            resp.raise_for_status()
            rows = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            result.checks_not_run.append(f"certificate transparency lookup failed: {type(exc).__name__}")
            return
        names: set[str] = set()
        for row in rows[:5000] if isinstance(rows, list) else []:
            for n in str(row.get("name_value", "")).split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n and (n == domain or n.endswith("." + domain)) and re.fullmatch(r"[a-z0-9.\-]+", n):
                    names.add(n)
        for n in sorted(names)[:500]:
            result.surface.append(SurfaceObservation(
                "subdomain", n, "", {"source": "certificate transparency", "scanned": False,
                                     "in_scope": ctx.guard.is_in_scope(f"https://{n}/")}))
        result.notes.append(f"{len(names)} related hostnames recorded from certificate transparency; none were "
                            "contacted (scope is never expanded automatically)")
        result.stats["ct_hostnames"] = len(names)

    # ------------------------------------------------------------------ public JavaScript
    def _scripts(self, request: ToolRequest, ctx: ToolContext, http: Any, result: ToolResult) -> list[tuple[str, Any]]:
        pages = [p for p in request.params.get("pages", []) if ctx.guard.is_in_scope(p)][:MAX_PAGES] or [request.target]
        scripts: list[str] = []
        for page in pages:
            try:
                ex = http.get(page, headers={"Accept": "text/html"})
            except ScopeViolation:
                continue
            if "html" not in (ex.header("content-type") or ""):
                continue
            for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", ex.text[:500_000], flags=re.I):
                url = urljoin(ex.final_url, src)
                if url not in scripts and ctx.guard.is_in_scope(url):
                    scripts.append(url)
                elif not ctx.guard.is_in_scope(url):
                    result.surface.append(SurfaceObservation("third_party_script", url[:500], "",
                                                             {"page": page, "requested": False}))
        out = []
        for url in scripts[:MAX_SCRIPTS]:
            try:
                ex = http.get(url, headers={"Accept": "application/javascript,*/*;q=0.5"})
            except ScopeViolation:
                continue
            if ex.status == 200:
                out.append((url, ex))
        return out

    def _js_assets(self, request: ToolRequest, ctx: ToolContext, result: ToolResult) -> None:
        with ctx.http() as http:
            scripts = self._scripts(request, ctx, http, result)
            result.stats["requests"] = http.request_count
        for url, ex in scripts:
            text = ex.text[:MAX_SCRIPT_BYTES]
            meta = {"url": url, "status": ex.status, "content_type": ex.header("content-type") or "",
                    "content_length": len(ex.body)}
            for name, version in _components(url, text):
                result.surface.append(SurfaceObservation("component", f"{name} {version}", "",
                                                         {"name": name, "version": version, "source": url}))
            for ep in sorted(set(JS_ENDPOINT.findall(text)))[:100]:
                result.surface.append(SurfaceObservation("js_endpoint", ep, "", {"script": url, "requested": False}))
            m = SOURCE_MAP.search(text)
            if m:
                map_url = urljoin(url, m.group(1))
                result.findings.append(_finding(
                    request, "source_map_public", "JavaScript source map referenced publicly", "public.js_assets",
                    url, f"{url} references a source map ({map_url}). The map was not requested.",
                    {**meta, "source_map": map_url, "requested": False}, dedupe_key=urlsplit(url).path))
            lines = text.splitlines()
            for name, pattern in CREDENTIAL_PATTERNS:
                for lineno, line in enumerate(lines[:20000], start=1):
                    if pattern.search(line):
                        result.findings.append(_finding(
                            request, "credential_pattern_public_js", "Credential-shaped string in public JavaScript",
                            "public.js_assets", url,
                            f"Line {lineno} of {url} contains a string matching the format of a {name}. The value "
                            "was not stored, retrieved or tested; whether it is a live credential is unknown.",
                            {**meta, "line": lineno, "pattern": name, "value_stored": False},
                            verification="suspected", confidence="medium", exposure_class="suspected_exposure",
                            dedupe_key=f"{urlsplit(url).path}:{lineno}:{name}",
                            reproduction=[f"View {url} line {lineno} in a browser's developer tools"]))
                        break
        if not scripts:
            result.checks_not_run.append("no same-origin JavaScript was linked from the public pages")
        else:
            result.checks_passed.append(f"{len(scripts)} public scripts analysed")

    # ------------------------------------------------------------------ exposure indicators
    def _exposure(self, request: ToolRequest, ctx: ToolContext, result: ToolResult) -> None:
        base = request.target.rstrip("/") + "/"
        with ctx.http() as http:
            rules = list(request.params.get("robots_disallow", []))
            if not rules:
                robots_url = urljoin(base, "robots.txt")
                if ctx.guard.is_in_scope(robots_url):
                    ex = http.get(robots_url)
                    if ex.status == 200:
                        rules = parse_robots(ex.text)[0]
            for rule in rules[:200]:
                if SENSITIVE.search(rule.rstrip("*$")):
                    loc = urljoin(base, rule.lstrip("/"))
                    result.findings.append(_finding(
                        request, "sensitive_path_advertised", "Sensitive-looking path advertised publicly",
                        "public.exposure_indicators", loc,
                        f"robots.txt lists {rule!r}. The path was not requested (robots.txt is honoured); whether it "
                        "is reachable or exposes data is unverified.",
                        {"source": "robots.txt", "path": rule, "requested": False},
                        verification="suspected", confidence="low", exposure_class="suspected_exposure",
                        dedupe_key=rule, reproduction=[f"GET {urljoin(base, 'robots.txt')} and read the Disallow lines"]))
            pages = [p for p in request.params.get("pages", []) if ctx.guard.is_in_scope(p)][:MAX_PAGES] or [base]
            linked: dict[str, str] = {}
            for page in pages:
                try:
                    ex = http.get(page, headers={"Accept": "text/html"})
                except ScopeViolation:
                    continue
                if "html" not in (ex.header("content-type") or ""):
                    continue
                parser = _LinkParser()
                try:
                    parser.feed(ex.text[:500_000])
                except Exception:  # noqa: S112 - malformed public HTML: skip the page
                    continue
                for link in parser.links[:300]:
                    url = urljoin(ex.final_url, link)
                    if urlsplit(url).scheme in ("http", "https") and SENSITIVE.search(urlsplit(url).path):
                        linked.setdefault(url, page)
            for url, page in list(linked.items())[:20]:
                path = urlsplit(url).path or "/"
                if not ctx.guard.is_in_scope(url):
                    if urlsplit(url).netloc.lower() == urlsplit(request.target).netloc.lower():
                        # Same origin but excluded by the signed scope (Black Box excludes sensitive locations):
                        # keep the indicator, make no request.
                        result.findings.append(_finding(
                            request, "sensitive_resource_linked", "Publicly linked resource looks sensitive",
                            "public.exposure_indicators", url,
                            f"{page} links to {path}. The resource was not requested because the assessment scope "
                            "excludes it; whether it is reachable or exposes data is unverified.",
                            {"source": "link", "linked_from": page, "url": url, "requested": False,
                             "content_retrieved": False, "reason": "excluded by assessment scope"},
                            verification="suspected", confidence="low", exposure_class="suspected_exposure",
                            dedupe_key=path, reproduction=[f"View the source of {page} and find the link to {path}"]))
                    continue
                if robots_blocked(path, rules):
                    result.notes.append(f"{path} is linked from {page} but disallowed by robots.txt; not requested")
                    continue
                ex = http.request("HEAD", url, follow_redirects=False)  # metadata only, never the content
                meta = {"source": "link", "linked_from": page, "url": url, "method": "HEAD", "status": ex.status,
                        "content_type": ex.header("content-type") or "",
                        "content_length": ex.header("content-length") or "", "content_retrieved": False}
                if 200 <= ex.status < 300:
                    result.findings.append(_finding(
                        request, "sensitive_resource_linked", "Publicly linked resource looks sensitive",
                        "public.exposure_indicators", url,
                        f"{page} links to {path}, which answers HTTP {ex.status} "
                        f"({meta['content_type'] or 'unknown type'}, {meta['content_length'] or '?'} bytes). Only "
                        "headers were requested; the content was not retrieved.", meta,
                        verification="suspected", confidence="medium", exposure_class="suspected_exposure",
                        dedupe_key=path, reproduction=[f"HEAD {url}"]))
                else:
                    result.checks_passed.append(f"linked resource {path} not served (HTTP {ex.status})")
            result.stats["requests"] = http.request_count
        result.notes.append("exposure indicators are unverified by design: validate them under an Authorized "
                            "Full assessment before treating them as vulnerabilities")

    # ------------------------------------------------------------------ advisories
    def _advisories(self, request: ToolRequest, ctx: ToolContext, result: ToolResult) -> None:
        components: dict[tuple[str, str], str] = {}
        for tech in request.params.get("technologies", []):
            for name, version in TECH_VERSION.findall(str(tech).split(":", 1)[-1]):
                components.setdefault((name.lower(), version), f"header {str(tech)[:80]}")
        with ctx.http() as http:
            for url, ex in self._scripts(request, ctx, http, result):
                for name, version in _components(url, ex.text[:MAX_SCRIPT_BYTES]):
                    components.setdefault((name, version), url)
            result.stats["requests"] = http.request_count
        queries, keys = [], []
        for (name, version), source in components.items():
            pkg = NPM_ALIASES.get(name, name)
            if pkg in NPM_PACKAGES:
                queries.append({"package": {"name": pkg, "ecosystem": "npm"}, "version": version})
                keys.append((pkg, version, source))
            else:
                result.checks_not_run.append(f"no advisory-database mapping for {name} {version}")
        if not queries:
            result.checks_not_run.append("no correlatable component versions were fingerprinted")
            return
        if not _external_lookups():
            result.checks_not_run.append("advisory correlation: external lookups disabled "
                                         "(RT_PUBLIC_INTEL_EXTERNAL_LOOKUPS)")
            return
        try:
            with _intel_client() as c:
                resp = c.post(f"{get_settings().osv_api_url.rstrip('/')}/v1/querybatch", json={"queries": queries})
            resp.raise_for_status()
            batches = resp.json().get("results", [])
        except (httpx.HTTPError, ValueError) as exc:
            result.checks_not_run.append(f"OSV lookup failed: {type(exc).__name__}")
            return
        for (pkg, version, source), batch in zip(keys, batches, strict=False):
            ids = [v.get("id") for v in (batch or {}).get("vulns", []) if v.get("id")]
            if not ids:
                result.checks_passed.append(f"{pkg} {version}: no public advisories")
                continue
            result.findings.append(_finding(
                request, "component_known_advisories", f"{pkg} {version} matches {len(ids)} public advisories",
                "intel.advisories", _origin(request.target),
                f"{pkg} {version} (fingerprinted from {source}) is listed in {len(ids)} OSV advisories: "
                f"{', '.join(ids[:10])}{' …' if len(ids) > 10 else ''}. Correlation is by advertised version; "
                "whether the vulnerable code paths are reachable is unverified.",
                {"component": pkg, "version": version, "fingerprint_source": source, "advisories": ids[:50],
                 "database": "OSV (api.osv.dev)"},
                verification="suspected", confidence="medium", component=f"{pkg} {version}",
                dedupe_key=f"{pkg}@{version}", references=[f"https://osv.dev/vulnerability/{i}" for i in ids[:10]]))


def _components(url: str, text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    m = FILENAME_VERSION.search(urlsplit(url).path)
    if m:
        found.append((m.group(1).lower(), m.group(2)))
    for name, version in BANNER.findall(text[:4000]):
        name = name.strip().lower()
        if name not in ("copyright", "license") and (name, version) not in found:
            found.append((name, version))
    return found[:10]


def _handshake(ip: str, port: int, host: str) -> dict[str, Any]:
    """One TLS handshake against the pinned address (SNI = host). Returns protocol and certificate facts."""
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    info: dict[str, Any] = {}
    trusted_ctx = ssl.create_default_context()
    trusted_ctx.check_hostname = False
    try:
        with socket.create_connection((ip, port), timeout=8) as sock, \
                trusted_ctx.wrap_socket(sock, server_hostname=host) as tls:
            info["protocol"] = tls.version()
            der = tls.getpeercert(binary_form=True)
            info["trusted"] = True
    except ssl.SSLCertVerificationError as exc:
        info["trusted"], info["trust_error"] = False, exc.verify_message
        insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=8) as sock, \
                    insecure.wrap_socket(sock, server_hostname=host) as tls:
                info["protocol"] = tls.version()
                der = tls.getpeercert(binary_form=True)
        except (OSError, ssl.SSLError) as exc2:
            return {"error": f"{type(exc2).__name__}"}
    except (OSError, ssl.SSLError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"[:200]}
    if not der:
        return {**info, "error": "no certificate presented"}
    cert = x509.load_der_x509_certificate(der)
    try:
        names = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(
            x509.DNSName)
    except x509.ExtensionNotFound:
        names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    names = [str(n).lower() for n in names]
    info.update({
        "issuer": cert.issuer.rfc4514_string()[:300], "subject": cert.subject.rfc4514_string()[:300],
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
        "names": names[:50], "hostname_match": any(_name_matches(host, n) for n in names),
    })
    return info


def _name_matches(host: str, name: str) -> bool:
    if name.startswith("*."):
        return host.endswith(name[1:]) and host.count(".") == name.count(".")
    return host == name
