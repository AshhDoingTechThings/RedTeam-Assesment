"""Logout invalidation test (intrusive: consumes the test session, so it always requires human approval)."""
from __future__ import annotations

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
from redteam.policy.catalog import Mode


class SessionInvalidationEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-session-invalidation", display_name="Logout invalidation tester",
        categories=("auth.session_invalidation",), target_types=("web_application", "api"),
        modes=(Mode.intrusive,), timeout_seconds=120,
        documentation="With one approved identity: request the protected URL (expect 200), call the logout "
                      "endpoint, then reuse the same token. A 2xx after logout proves the session was not revoked "
                      "server-side. The identity's session is consumed.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        result = ToolResult()
        protected = request.params.get("protected_url")
        logout = request.params.get("logout_url")
        ident_id = request.params.get("identity_id")
        ident = ctx.identities.get(str(ident_id)) if ident_id else None
        if not (protected and logout and ident):
            result.checks_not_run.append("logout invalidation: protected_url, logout_url and identity required")
            return result
        with ctx.http() as http:
            try:
                before = http.get(protected, identity=ident, follow_redirects=False)
                if not 200 <= before.status < 300:
                    result.checks_not_run.append(f"identity could not access protected URL (HTTP {before.status})")
                    return result
                out = http.request(request.params.get("logout_method", "POST"), logout, identity=ident,
                                   follow_redirects=False)
                after = http.get(protected, identity=ident, follow_redirects=False)
                secrets = ctx.all_secret_values()
                if 200 <= after.status < 300 and after.body == before.body:
                    result.findings.append(NormalizedFinding(
                        type_key="session_not_invalidated_on_logout", title="Session remains valid after logout",
                        category=request.category, asset_id=request.asset.get("id"), endpoint=protected,
                        description=f"After logout (HTTP {out.status}) the same session credential still returned "
                                    f"HTTP {after.status} with the protected content.",
                        verification="confirmed", confidence="high", testing_identity=ident.label,
                        expected_permission="deny after logout", observed_permission=f"allowed (HTTP {after.status})",
                        evidence=[EvidenceItem("http_exchange", {"before_logout": before.to_evidence(secrets=secrets),
                                                                 "logout": out.to_evidence(secrets=secrets),
                                                                 "after_logout": after.to_evidence(secrets=secrets)})],
                        reproduction=[f"GET {protected} with the session (200)", f"Call logout {logout}",
                                      f"GET {protected} again with the same session: still {after.status}"],
                        dedupe_key=ident.identity_id))
                else:
                    result.checks_passed.append(f"session revoked on logout (HTTP {after.status} after logout)")
            except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
                result.status = "partial"
                result.notes.append(f"stopped early: {exc}")
            result.stats = {"requests": http.request_count, "identity_consumed": ident.label}
        return result
