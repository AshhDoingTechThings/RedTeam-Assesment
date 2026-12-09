"""Specialized agents. Each agent knows which categories it owns and turns the planning context into
typed task proposals. Agents never execute anything themselves: proposals go through the policy engine
and the dispatcher, which runs them as signed scanner jobs."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from redteam.policy.engine import TaskProposal


@dataclass
class PlanningContext:
    phase: str  # recon | assessment
    categories: list[str]
    assets: list[dict[str, Any]]  # {id, type, identifier, name, criticality, attributes}
    identities: list[dict[str, Any]]  # {id, name, role_label} - never secrets
    canaries: dict[str, list[dict[str, Any]]]  # asset_id -> canary configs
    api_operations: dict[str, list[dict[str, Any]]]  # asset_id -> operations discovered
    db_credentials: set[str] = field(default_factory=set)  # asset ids with an authorized DB connection
    cloud_credentials: set[str] = field(default_factory=set)
    pages: dict[str, list[str]] = field(default_factory=dict)  # asset_id -> discovered HTML pages


CRIT_BOOST = {"low": 0, "medium": 5, "high": 10, "critical": 15}


class Agent:
    key = "agent"
    name = "Agent"
    description = ""
    categories: tuple[str, ...] = ()
    phase = "assessment"

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        return []

    def _assets(self, ctx: PlanningContext, types: tuple[str, ...]) -> list[dict[str, Any]]:
        return [a for a in ctx.assets if a["type"] in types]

    def _p(self, tool: str, category: str, asset: dict[str, Any], base: int, rationale: str,
           params: dict[str, Any] | None = None, target: str | None = None, disc: str = "") -> TaskProposal:
        return TaskProposal(agent=self.key, tool=tool, category=category, asset_id=asset["id"],
                            target=target or asset["identifier"], params=params or {},
                            priority=min(100, base + CRIT_BOOST.get(asset.get("criticality", "medium"), 5)),
                            rationale=rationale, discriminator=disc)

    def describe(self) -> dict[str, Any]:
        return {"key": self.key, "name": self.name, "description": self.description,
                "categories": list(self.categories)}


WEB = ("web_application", "api")


class ReconnaissanceAgent(Agent):
    key, name, phase = "recon", "Reconnaissance Agent", "recon"
    description = "Discovers in-scope routes, technologies and documented APIs; maps the attack surface."
    categories = ("recon.discovery",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if ctx.phase != "recon" or "recon.discovery" not in ctx.categories:
            return []
        return [self._p("rt-discovery", "recon.discovery", a, 90,
                        "Map routes and published API specifications before deeper testing.",
                        {"api_spec_paths": a["attributes"].get("api_spec_paths")} if a["attributes"].get(
                            "api_spec_paths") else {})
                for a in self._assets(ctx, WEB)]


class WebSecurityAgent(Agent):
    key, name = "web", "Web Security Agent"
    description = "Assesses web configuration: security headers, cookies, CORS, sensitive file exposure, DAST."
    categories = ("web.headers", "web.cors", "web.exposure", "web.dast_passive", "web.dast_active",
                  "evidence.screenshot")

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        out = []
        for a in self._assets(ctx, WEB):
            pages = [p for p in ctx.pages.get(a["id"], []) if p.rstrip("/") != a["identifier"].rstrip("/")][:4]
            extra = {"extra_pages": pages} if pages else {}
            if "web.headers" in ctx.categories:
                out.append(self._p("rt-web-config", "web.headers", a, 70,
                                   "Passive header and cookie review is zero-impact and broadly informative.", extra))
            if "web.cors" in ctx.categories:
                out.append(self._p("rt-web-config", "web.cors", a, 60,
                                   "A single probe-origin request reveals credentialed CORS trust.", extra))
            if "web.exposure" in ctx.categories:
                out.append(self._p("rt-exposure", "web.exposure", a, 65,
                                   "Exposed .git/.env files are high impact and cheap to verify."))
            if "web.dast_passive" in ctx.categories:
                out.append(self._p("zap", "web.dast_passive", a, 40, "ZAP spider with passive rules."))
            if "web.dast_active" in ctx.categories:
                out.append(self._p("zap", "web.dast_active", a, 20,
                                   "Active payload testing for injection classes; intrusive, needs approval."))
                out.append(self._p("nuclei", "web.dast_active", a, 20,
                                   "Known-vulnerability templates; intrusive, needs approval."))
            if "evidence.screenshot" in ctx.categories and a["type"] == "web_application":
                out.append(self._p("playwright", "evidence.screenshot", a, 10, "Visual evidence of key pages.",
                                   {"pages": pages}))
        return out


class AuthenticationAgent(Agent):
    key, name = "authn", "Authentication Agent"
    description = "Evaluates session tokens and cookies of approved identities and logout invalidation."
    categories = ("auth.session", "auth.session_invalidation")

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        out = []
        for a in self._assets(ctx, WEB):
            attrs = a["attributes"]
            if "auth.session" in ctx.categories:
                out.append(self._p("rt-web-config", "auth.session", a, 55,
                                   "Review cookies/tokens issued to approved identities and anonymous access to "
                                   "the owner-designated protected page.",
                                   {k: attrs[k] for k in ("protected_url", "login_url") if attrs.get(k)}))
            if "auth.session_invalidation" in ctx.categories and attrs.get("logout_url") and attrs.get("protected_url"):
                ident = next((i for i in ctx.identities if i["role_label"] != "anonymous"), None)
                if ident:
                    out.append(self._p("rt-session-invalidation", "auth.session_invalidation", a, 30,
                                       f"Confirm logout revokes the session (consumes {ident['name']}'s session).",
                                       {"protected_url": attrs["protected_url"], "logout_url": attrs["logout_url"],
                                        "logout_method": attrs.get("logout_method", "POST"),
                                        "identity_id": ident["id"]}))
        return out


class AuthorizationAgent(Agent):
    key, name = "authz", "Authorization Agent"
    description = "Tests object- and function-level permissions with owner-registered canary resources."
    categories = ("authz.access_control",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if "authz.access_control" not in ctx.categories:
            return []
        out = []
        for a in self._assets(ctx, WEB):
            canaries = [c for c in ctx.canaries.get(a["id"], []) if c.get("resource_url")]
            if canaries:
                out.append(self._p("rt-access-control", "authz.access_control", a, 80,
                                   f"Verify {len(canaries)} canary permission boundaries across "
                                   f"{len(ctx.identities)} identities (highest business impact class).",
                                   {"canaries": canaries}))
        return out


class ApiSecurityAgent(Agent):
    key, name = "api", "API Security Agent"
    description = "Inventories documented API operations, verifies authentication enforcement, data exposure."
    categories = ("api.security",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if "api.security" not in ctx.categories or ctx.phase != "assessment":
            return []
        out = []
        for a in self._assets(ctx, WEB):
            ops = ctx.api_operations.get(a["id"], [])
            if ops:
                out.append(self._p("rt-api-security", "api.security", a, 75,
                                   f"{len(ops)} documented operations discovered; verify declared auth is enforced.",
                                   {"operations": ops}))
        return out


class DatabaseSecurityAgent(Agent):
    key, name = "database", "Database Security Agent"
    description = "Audits database roles, privileges, RLS, TLS and auth settings through authorized connections."
    categories = ("db.config_audit",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if "db.config_audit" not in ctx.categories:
            return []
        return [self._p("rt-db-audit", "db.config_audit", a, 70, "Read-only catalog audit via owner connection.",
                        {k: a["attributes"][k] for k in ("schemas", "tenant_columns") if a["attributes"].get(k)})
                for a in self._assets(ctx, ("database",)) if a["id"] in ctx.db_credentials]
