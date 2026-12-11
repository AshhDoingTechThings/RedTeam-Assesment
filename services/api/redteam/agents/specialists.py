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
    assessment_mode: str = "authorized_full"  # from the signed scope; agents adapt, the policy engine enforces
    technologies: dict[str, list[str]] = field(default_factory=dict)  # asset_id -> "server: nginx/1.25" etc.

    knowledge_mode: str = "black_box"

    @property
    def black_box(self) -> bool:
        """External Discovery (the passive scope; legacy name External Black Box)."""
        return self.assessment_mode == "external_black_box"

    @property
    def black_box_discovery(self) -> bool:
        return self.black_box


CRIT_BOOST = {"low": 0, "medium": 5, "high": 10, "critical": 15}


class Agent:
    """A specialist with its own tool registry and permission policy: it may only propose ``tools`` for
    ``categories`` (enforced by the policy engine for every proposal, see AGENT_PERMISSIONS), and on top of that
    every proposal must pass the assessment's authorization scope, knowledge mode and signed scope."""

    key = "agent"
    name = "Agent"
    description = ""
    categories: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    phase = "assessment"
    kind = "testing"  # testing | analysis (analysis agents run no tools against targets)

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
        from redteam.policy.modes import CATEGORY_MIN_KNOWLEDGE

        return {"key": self.key, "name": self.name, "description": self.description, "kind": self.kind,
                "phase": self.phase, "categories": list(self.categories), "tools": list(self.tools),
                "permissions": {c: {"min_knowledge": CATEGORY_MIN_KNOWLEDGE.get(c, "black_box").__str__(),
                                    "external_discovery": c in _external()} for c in self.categories}}


WEB = ("web_application", "api")


class ReconnaissanceAgent(Agent):
    key, name, phase = "recon", "Reconnaissance Agent", "recon"
    tools = ("rt-discovery",)
    description = "Discovers in-scope routes, technologies and documented APIs; maps the attack surface."
    categories = ("recon.discovery",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if ctx.phase != "recon" or "recon.discovery" not in ctx.categories:
            return []
        if ctx.black_box:
            # Public crawl only: robots.txt honoured, small page budget, no guessed API-specification paths.
            return [self._p("rt-discovery", "recon.discovery", a, 90,
                            "Map the publicly linked surface (robots.txt honoured) for passive analysis.",
                            {"respect_robots": True, "max_pages": 25, "max_depth": 2, "api_spec_paths": []})
                    for a in self._assets(ctx, WEB)]
        return [self._p("rt-discovery", "recon.discovery", a, 90,
                        "Map routes and published API specifications before deeper testing.",
                        {"api_spec_paths": a["attributes"].get("api_spec_paths")} if a["attributes"].get(
                            "api_spec_paths") else {})
                for a in self._assets(ctx, WEB)]


class WebSecurityAgent(Agent):
    key, name = "web", "Web Application Security Agent"
    tools = ("rt-web-config", "rt-exposure", "zap", "nuclei", "playwright")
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
    key, name = "authn", "Authentication Security Agent"
    tools = ("rt-web-config", "rt-session-invalidation")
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
    key, name = "authz", "Authorization Security Agent"
    tools = ("rt-access-control",)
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
    tools = ("rt-api-security",)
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
    tools = ("rt-db-audit",)
    description = "Audits database roles, privileges, RLS, TLS and auth settings through authorized connections."
    categories = ("db.config_audit",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if "db.config_audit" not in ctx.categories:
            return []
        return [self._p("rt-db-audit", "db.config_audit", a, 70, "Read-only catalog audit via owner connection.",
                        {k: a["attributes"][k] for k in ("schemas", "tenant_columns") if a["attributes"].get(k)})
                for a in self._assets(ctx, ("database",)) if a["id"] in ctx.db_credentials]


class DataExposureAgent(Agent):
    key, name = "exposure", "Data Exposure Agent"
    tools = ("rt-access-control",)
    description = "Creates synthetic canary records, verifies they stay inside their permission boundary, cleans up."
    categories = ("data.exposure",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if "data.exposure" not in ctx.categories:
            return []
        out = []
        for a in self._assets(ctx, WEB):
            canaries = [c for c in ctx.canaries.get(a["id"], []) if c.get("create_request")]
            if canaries:
                out.append(self._p("rt-access-control", "data.exposure", a, 78,
                                   f"Verify synthetic data exposure for {len(canaries)} canary record types.",
                                   {"canaries": canaries}))
        return out


class CloudSecurityAgent(Agent):
    key, name = "cloud", "Cloud Security Agent"
    tools = ("rt-cloud-aws",)
    description = "Reviews storage exposure, IAM hygiene and network rules via read-only roles."
    categories = ("cloud.config_audit",)

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if "cloud.config_audit" not in ctx.categories:
            return []
        return [self._p("rt-cloud-aws", "cloud.config_audit", a, 70, "Read-only AWS configuration review.")
                for a in self._assets(ctx, ("cloud_account",)) if a["id"] in ctx.cloud_credentials]


class CodeSecurityAgent(Agent):
    key, name = "code", "Code & Supply Chain Agent"
    tools = ("semgrep", "gitleaks", "trivy")
    description = "Runs SAST, secret scanning and dependency scanning on authorized repositories."
    categories = ("code.sast", "code.secrets", "code.dependencies")

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        out = []
        for a in self._assets(ctx, ("repository",)):
            if "code.secrets" in ctx.categories:
                out.append(self._p("gitleaks", "code.secrets", a, 70, "Committed secrets are immediately exploitable."))
            if "code.sast" in ctx.categories:
                out.append(self._p("semgrep", "code.sast", a, 60, "Static analysis for injection and auth flaws.",
                                   {"rulesets": a["attributes"]["rulesets"]} if a["attributes"].get("rulesets")
                                   else {}))
            if "code.dependencies" in ctx.categories:
                out.append(self._p("trivy", "code.dependencies", a, 55, "Known-vulnerable dependencies and IaC."))
        return out


class PublicIntelligenceAgent(Agent):
    key, name = "intel", "Public Intelligence Agent"
    tools = ("rt-public-intel",)
    description = ("Passive public attack-surface intelligence: DNS and email authentication, TLS, certificate "
                   "transparency, public JavaScript, exposure indicators and advisory correlation. Records "
                   "indicators without retrieving sensitive content.")
    categories = ("public.dns", "public.tls", "public.ct", "public.js_assets", "public.exposure_indicators",
                  "intel.advisories")
    priorities = {"public.tls": 75, "public.dns": 70, "public.js_assets": 60, "public.exposure_indicators": 55,
                  "intel.advisories": 50, "public.ct": 45}

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        out = []
        for a in self._assets(ctx, WEB):
            others = [p for p in ctx.pages.get(a["id"], []) if p.rstrip("/") != a["identifier"].rstrip("/")][:4]
            pages = [a["identifier"], *others]
            for cat in self.categories:
                if cat not in ctx.categories:
                    continue
                params: dict[str, Any] = {}
                if cat in ("public.js_assets", "public.exposure_indicators", "intel.advisories") and others:
                    params["pages"] = pages
                if cat == "intel.advisories" and ctx.technologies.get(a["id"]):
                    params["technologies"] = ctx.technologies[a["id"]][:30]
                out.append(self._p("rt-public-intel", cat, a, self.priorities[cat],
                                   CATEGORY_RATIONALE[cat], params))
        return out


CATEGORY_RATIONALE = {
    "public.dns": "Public DNS: SPF/DMARC/CAA posture of the registered domain.",
    "public.tls": "One TLS handshake: protocol, certificate validity and expiry.",
    "public.ct": "Certificate-transparency hostnames are recorded as surface, never scanned.",
    "public.js_assets": "Same-origin public scripts: libraries, API references, source maps, credential patterns "
                        "(values never stored).",
    "public.exposure_indicators": "robots.txt and links that advertise sensitive resources: recorded, not fetched.",
    "intel.advisories": "Correlate fingerprinted component versions with public advisories (OSV).",
}


class InfrastructureSecurityAgent(Agent):
    key, name = "infra", "Infrastructure Security Agent"
    description = ("Network service exposure on the authorized ports only (Nmap, connect scan with light version "
                   "detection, no scripts) and in-depth TLS configuration testing (testssl.sh). Authorized "
                   "engagements only.")
    categories = ("infra.network", "public.tls")
    tools = ("nmap", "testssl")

    def propose(self, ctx: PlanningContext) -> list[TaskProposal]:
        if ctx.black_box_discovery:
            return []  # active network/TLS probing is beyond External Discovery
        out = []
        for a in self._assets(ctx, WEB):
            if "infra.network" in ctx.categories:
                out.append(self._p("nmap", "infra.network", a, 65,
                                   "Identify exposed services and versions on the authorized ports."))
            if "public.tls" in ctx.categories and a["identifier"].startswith("https://"):
                out.append(self._p("testssl", "public.tls", a, 58,
                                   "Full TLS protocol, cipher and known-vulnerability review of the endpoint."))
        return out


class EvidenceVerificationAgent(Agent):
    key, name = "verification", "Evidence Verification Agent"
    kind = "analysis"
    description = ("Validates and de-duplicates findings, enforces evidence requirements for validated/confirmed "
                   "status (a scanner report alone is never 'confirmed'), assigns confidence and records coverage.")


class AttackPathIntelligenceAgent(Agent):
    key, name = "attack_path", "Attack Path Intelligence Agent"
    kind = "analysis"
    description = ("Builds the attack-path graph (assets, entry points, authentication boundaries, API "
                   "dependencies, trust relationships, vulnerabilities, data resources, control failures) and "
                   "separates verified paths from hypothetical ones.")


class RiskAnalysisAgent(Agent):
    key, name = "risk", "Risk Analysis Agent"
    kind = "analysis"
    description = ("Prioritises risk from verified evidence only: verified attack paths, confirmed impact and asset "
                   "criticality. Speculative chains are listed but never raise the risk score.")


class RemediationAgent(Agent):
    key, name = "remediation", "Remediation Agent"
    kind = "analysis"
    description = "Explains root causes, creates remediation tasks and verifies fixes through retests."


def _external() -> frozenset[str]:
    from redteam.policy.modes import BLACK_BOX_CATEGORIES

    return BLACK_BOX_CATEGORIES


SPECIALISTS: list[Agent] = [ReconnaissanceAgent(), WebSecurityAgent(), AuthenticationAgent(), AuthorizationAgent(),
                            ApiSecurityAgent(), DatabaseSecurityAgent(), DataExposureAgent(), CloudSecurityAgent(),
                            InfrastructureSecurityAgent(), CodeSecurityAgent(), PublicIntelligenceAgent()]
ANALYSTS: list[Agent] = [EvidenceVerificationAgent(), AttackPathIntelligenceAgent(), RiskAnalysisAgent(),
                         RemediationAgent()]
ALL_AGENTS: list[Agent] = [*SPECIALISTS, *ANALYSTS]
# agent key -> (tools it may use, categories it may run). Analysis agents run no tools against targets.
AGENT_PERMISSIONS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    a.key: (frozenset(a.tools), frozenset(a.categories)) for a in ALL_AGENTS}
