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


class AccessControlEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-access-control", display_name="Canary access-control verifier",
        categories=("authz.access_control", "data.exposure"), target_types=("web_application", "api"),
        modes=(Mode.safe_active,), timeout_seconds=600,
        documentation="Verifies the permission boundary of owner-registered canary resources for each approved "
                      "test identity. Results are classified as verified synthetic data access, confirmed "
                      "authorization failure, suspected exposure or unverified.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        result = ToolResult()
        canaries: list[dict[str, Any]] = request.params.get("canaries", [])
        canary_results: list[dict[str, Any]] = []
        if not canaries:
            result.checks_not_run.append("no canary resources registered for this asset")
            return result
        with ctx.http() as http:
            try:
                for c in canaries:
                    canary_results.append(self._verify(request, ctx, http, c, result))
            except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
                result.status = "partial"
                result.notes.append(f"stopped early: {exc}")
            result.stats = {"requests": http.request_count, "canary_results": canary_results}
        return result

    def _verify(self, request: ToolRequest, ctx: ToolContext, http, c: dict[str, Any],
                result: ToolResult) -> dict[str, Any]:
        marker = c["marker"]
        owner = ctx.identities.get(str(c["owner_identity_id"]))
        outcome: dict[str, Any] = {"canary_id": c["id"], "observations": [], "created": False, "cleaned_up": False}
        if owner is None:
            result.checks_not_run.append(f"canary '{c['name']}': owner identity credentials unavailable")
            outcome["status"] = "unverified"
            return outcome
        url = c.get("resource_url") or ""
        created_id = None
        try:
            if request.category == "data.exposure" and c.get("create_request"):
                url, created_id = self._create(ctx, http, c, owner)
                outcome["created"] = True
            if not url:
                result.checks_not_run.append(f"canary '{c['name']}': no resource URL")
                outcome["status"] = "unverified"
                return outcome
            owner_ex = http.get(url, identity=owner, follow_redirects=False)
            if not (200 <= owner_ex.status < 300 and marker in owner_ex.text):
                result.findings.append(NormalizedFinding(
                    type_key="canary_setup_unverified", title=f"Canary '{c['name']}' could not be verified",
                    category=request.category, asset_id=request.asset.get("id"), endpoint=url,
                    description=f"The owner identity received HTTP {owner_ex.status} and the marker was "
                                f"{'present' if marker in owner_ex.text else 'absent'}; access-control results for "
                                "this canary are inconclusive.",
                    verification="unverified", confidence="low", exposure_class="unverified",
                    testing_identity=owner.label, dedupe_key=str(c["id"]),
                    evidence=[EvidenceItem("canary_check", {"owner": owner_ex.to_evidence(
                        keep=(marker,), secrets=ctx.all_secret_values(), body_limit=300)})]))
                outcome["status"] = "unverified"
                return outcome
            expected: dict[str, str] = dict(c.get("expected_access", {}))
            expected.setdefault("anonymous", "deny")
            matrix = []
            for ident_id, exp in expected.items():
                if ident_id == str(c["owner_identity_id"]):
                    continue
                ident = ANONYMOUS if ident_id == "anonymous" else ctx.identities.get(ident_id)
                if ident is None:
                    result.checks_not_run.append(f"canary '{c['name']}': identity {ident_id} unavailable")
                    continue
                ex = http.get(url, identity=ident, follow_redirects=False)
                row = self._evaluate(request, ctx, c, url, ident, exp, ex, owner_ex, result)
                matrix.append(row)
            outcome["observations"] = matrix
            outcome["status"] = "exposed" if any(r["violation"] for r in matrix) else "protected"
            if outcome["status"] == "protected":
                result.checks_passed.append(f"canary '{c['name']}' protected for {len(matrix)} identities")
            return outcome
        except ScopeViolation as exc:
            result.checks_not_run.append(f"canary '{c['name']}': {exc.reason}")
            outcome["status"] = "unverified"
            return outcome
        finally:
            if created_id is not None or (c.get("cleanup_url_template") and outcome.get("created")):
                outcome["cleaned_up"] = self._cleanup(ctx, http, c, owner, created_id, result)

    def _create(self, ctx: ToolContext, http, c: dict[str, Any], owner: IdentityMaterial) -> tuple[str, str]:
        cr = c["create_request"]
        body = str(cr.get("body", "")).replace("{marker}", c["marker"])
        ex = http.request(cr.get("method", "POST"), cr["url"], identity=owner, content=body.encode(),
                          headers={"Content-Type": cr.get("content_type", "application/json")},
                          follow_redirects=False)
        if not 200 <= ex.status < 300:
            raise ScopeViolation(f"canary creation failed with HTTP {ex.status}")
        created_id = str(_json_path(json.loads(ex.body), cr.get("id_json_path", "id")))
        return c["read_url_template"].replace("{id}", created_id), created_id

    def _cleanup(self, ctx: ToolContext, http, c: dict[str, Any], owner: IdentityMaterial,
                 created_id: str | None, result: ToolResult) -> bool:
        tmpl = c.get("cleanup_url_template")
        if not tmpl:
            result.notes.append(f"canary '{c['name']}' has no cleanup endpoint; owner must delete it manually")
            return False
        try:
            ex = http.request("DELETE", tmpl.replace("{id}", created_id or ""), identity=owner,
                              follow_redirects=False)
            ok = 200 <= ex.status < 300
            if not ok:
                result.notes.append(f"canary '{c['name']}' cleanup returned HTTP {ex.status}")
            return ok
        except Exception as exc:
            result.notes.append(f"canary '{c['name']}' cleanup failed: {exc}")
            return False

    def _evaluate(self, request: ToolRequest, ctx: ToolContext, c: dict[str, Any], url: str,
                  ident: IdentityMaterial, expected: str, ex: HttpExchange, owner_ex: HttpExchange,
                  result: ToolResult) -> dict[str, Any]:
        marker = c["marker"]
        allowed = 200 <= ex.status < 300
        marker_seen = marker in ex.text
        row = {"identity": ident.label, "expected": expected, "status": ex.status, "marker_present": marker_seen,
               "violation": False, "classification": "as_expected"}
        if expected == "allow":
            if not allowed:
                result.notes.append(f"canary '{c['name']}': {ident.label} expected allow but got HTTP {ex.status}")
                row["classification"] = "unexpected_denial"
            return row
        if not allowed:
            return row
        row["violation"] = True
        is_function = c.get("kind") == "function"
        if marker_seen:
            if request.category == "data.exposure":
                type_key, exposure, title = ("synthetic_data_exposure", "verified_synthetic_data_access",
                                             "Protected synthetic record readable by unauthorized identity")
            else:
                type_key = "broken_function_level_authorization" if is_function else "broken_object_level_authorization"
                exposure = "confirmed_authorization_failure"
                title = ("Broken function-level authorization (BFLA)" if is_function
                         else "Broken object-level authorization (IDOR/BOLA)")
            verification, confidence = "confirmed", "high"
        else:
            type_key, exposure, verification, confidence = ("broken_object_level_authorization",
                                                            "suspected_exposure", "suspected", "low")
            title = "Canary endpoint answered unauthorized identity (marker not observed)"
        row["classification"] = exposure
        evidence = {
            "canary": {"name": c["name"], "marker": marker, "url": url},
            "expected_access": expected, "observed_status": ex.status, "marker_present": marker_seen,
            "owner_control": owner_ex.to_evidence(keep=(marker,), secrets=ctx.all_secret_values(), body_limit=300),
            "unauthorized_request": ex.to_evidence(keep=(marker,), secrets=ctx.all_secret_values(), body_limit=300),
        }
        result.findings.append(NormalizedFinding(
            type_key=type_key, title=title, category=request.category, asset_id=request.asset.get("id"),
            endpoint=f"GET {url}", component=c["name"],
            description=(f"The canary resource '{c['name']}' is owned by '{owner_ex.identity}' and must not be "
                         f"accessible to '{ident.label}'. The request returned HTTP {ex.status}"
                         + (" and the response contained the canary's unique marker, proving unauthorized read "
                            "access to protected data." if marker_seen else
                            ", but the canary marker was not present in the response; manual review required.")),
            verification=verification, confidence=confidence, exposure_class=exposure,
            testing_identity=ident.label, expected_permission=f"deny ({c['name']} owned by {owner_ex.identity})",
            observed_permission=f"allowed (HTTP {ex.status}, marker {'present' if marker_seen else 'absent'})",
            evidence=[EvidenceItem("canary_check", evidence)],
            reproduction=[f"As '{owner_ex.identity}', GET {url}: expect the marker {marker}",
                          f"As '{ident.label}', GET {url}",
                          f"Observe HTTP {ex.status}" + (" and the marker in the body" if marker_seen else "")],
            dedupe_key=f"{c['id']}:{ident.identity_id}"))
        return row
