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


class ApiSecurityEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-api-security", display_name="API security analyzer", categories=("api.security",),
        target_types=("api", "web_application"), modes=(Mode.safe_active,), timeout_seconds=600,
        documentation="Calls documented GET operations without path parameters anonymously (and with approved "
                      "identities) to verify declared authentication is enforced and to detect sensitive "
                      "fields in responses. Never calls mutating methods.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        result = ToolResult()
        ops: list[dict[str, Any]] = list(request.params.get("operations", []))[:200]
        if not ops:
            result.checks_not_run.append("no documented API operations were discovered for this asset")
            result.status = "succeeded"
            return result
        base = request.target.rstrip("/") + "/"
        identities = [i for i in ctx.identities.values() if i.auth_type != "none"]
        skipped_mutating = skipped_params = 0
        with ctx.http() as http:
            try:
                for op in ops:
                    if op.get("method") != "GET":
                        skipped_mutating += 1
                        continue
                    if op.get("path_params"):
                        skipped_params += 1
                        continue
                    url = urljoin(base, str(op["path"]).lstrip("/"))
                    try:
                        anon = http.get(url, headers={"Accept": "application/json"}, follow_redirects=False)
                    except ScopeViolation as exc:
                        result.checks_not_run.append(f"GET {op['path']}: {exc.reason}")
                        continue
                    body = _json(anon)
                    if op.get("requires_auth"):
                        if 200 <= anon.status < 300 and anon.body.strip():
                            result.findings.append(NormalizedFinding(
                                type_key="api_missing_authentication",
                                title="Protected API operation accessible without authentication",
                                category="api.security", asset_id=request.asset.get("id"), endpoint=f"GET {url}",
                                component=op.get("operation_id", ""),
                                description=f"`GET {op['path']}` declares a security requirement in the API "
                                            f"specification but returned HTTP {anon.status} with a response body "
                                            "to an unauthenticated request.",
                                verification="validated", confidence="high", testing_identity="anonymous",
                                expected_permission="deny (401/403) - specification requires authentication",
                                observed_permission=f"allowed (HTTP {anon.status})",
                                evidence=[EvidenceItem("http_exchange",
                                                       anon.to_evidence(secrets=ctx.all_secret_values()))],
                                reproduction=[f"curl -i '{url}'  # no Authorization header",
                                              f"Observe HTTP {anon.status} and data in the response body"],
                                dedupe_key=f"GET {urlsplit(url).path}"))
                        else:
                            result.checks_passed.append(f"GET {op['path']} rejects anonymous calls "
                                                        f"(HTTP {anon.status})")
                    elif not op.get("security_declared") and 200 <= anon.status < 300 and body is not None:
                        result.findings.append(NormalizedFinding(
                            type_key="api_operation_without_security", title="API operation declares no authentication",
                            category="api.security", asset_id=request.asset.get("id"), endpoint=f"GET {url}",
                            component=op.get("operation_id", ""),
                            description=f"`GET {op['path']}` has no security requirement in the specification "
                                        "and returns data anonymously. Confirm this data is meant to be public.",
                            verification="suspected", confidence="low", testing_identity="anonymous",
                            evidence=[EvidenceItem("http_exchange", anon.to_evidence(secrets=ctx.all_secret_values(),
                                                                                     body_limit=512))],
                            reproduction=[f"GET {url} without credentials"], dedupe_key=f"GET {urlsplit(url).path}"))
                    exchanges = [anon] + [http.get(url, identity=i, headers={"Accept": "application/json"},
                                                   follow_redirects=False) for i in identities[:2]]
                    for ex in exchanges:
                        data = _json(ex)
                        keys = _sensitive_keys(data) if data is not None and 200 <= ex.status < 300 else set()
                        if keys:
                            result.findings.append(NormalizedFinding(
                                type_key="api_excessive_data_exposure",
                                title="API response contains sensitive-looking fields", category="api.security",
                                asset_id=request.asset.get("id"), endpoint=f"GET {url}",
                                description=f"The response to `GET {op['path']}` (identity: {ex.identity}) contains "
                                            f"fields that look sensitive: {', '.join(sorted(keys))}. Values were "
                                            "redacted from evidence.",
                                verification="suspected", confidence="medium", testing_identity=ex.identity,
                                evidence=[EvidenceItem("http_exchange", {**ex.to_evidence(
                                    secrets=ctx.all_secret_values(), body_limit=0), "sensitive_fields": sorted(keys)})],
                                reproduction=[f"GET {url} as {ex.identity}",
                                              f"Inspect fields: {', '.join(sorted(keys))}"],
                                dedupe_key=f"GET {urlsplit(url).path}"))
                            break
            except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
                result.status = "partial"
                result.notes.append(f"stopped early: {exc}")
            result.stats = {"requests": http.request_count, "operations": len(ops)}
        if skipped_mutating:
            result.checks_not_run.append(f"{skipped_mutating} mutating operations (POST/PUT/PATCH/DELETE) were not "
                                         "called by design")
        if skipped_params:
            result.checks_not_run.append(f"{skipped_params} parameterized operations need canary resources for "
                                         "object-level authorization testing")
        return result
