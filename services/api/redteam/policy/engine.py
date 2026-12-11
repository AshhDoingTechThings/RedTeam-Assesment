"""Security Policy Engine: the gate every proposed task passes before it can run, whoever proposed it."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from redteam.integrations.registry import ToolRegistry
from redteam.policy.catalog import CATEGORIES, Mode
from redteam.policy.modes import BLACK_BOX_FORBIDDEN_PARAMS, combination_problems, knowledge_violations
from redteam.scope.guard import ScopeGuard, ScopeViolation

URL_TARGET_TYPES = ("web_application", "api")


@dataclass
class TaskProposal:
    agent: str
    tool: str
    category: str
    asset_id: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)
    priority: int = 50
    rationale: str = ""
    discriminator: str = ""

    @property
    def catalog_key(self) -> str:
        key = f"{self.agent}:{self.tool}:{self.category}:{self.asset_id}"
        return f"{key}:{self.discriminator}" if self.discriminator else key


def agent_permission_problem(agent: str, tool: str, category: str) -> str | None:
    """Each specialist agent has its own tool registry and category permissions (AGENT_REGISTRY.md); a proposal
    outside them is refused even if the assessment would otherwise allow it."""
    from redteam.agents.specialists import AGENT_PERMISSIONS

    perm = AGENT_PERMISSIONS.get(agent)
    if perm is None:
        return f"agent {agent!r} is not registered"
    tools, categories = perm
    if tool not in tools:
        return f"{agent} agent is not permitted to use {tool}"
    if category not in categories:
        return f"{agent} agent is not permitted to run {category}"
    return None


@dataclass
class PolicyDecision:
    allowed: bool
    requires_approval: bool
    reasons: list[str]
    tool_available: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "requires_approval": self.requires_approval, "reasons": self.reasons,
                "tool_available": self.tool_available}


def evaluate(p: TaskProposal, *, guard: ScopeGuard, registry: ToolRegistry, assessment_categories: list[str],
             identity_count: int, environment: str, tool_health: dict[str, bool],
             knowledge_mode: str | None = None) -> PolicyDecision:
    reasons: list[str] = []
    try:
        adapter = registry.get(p.tool)
    except KeyError:
        return PolicyDecision(False, False, [f"tool {p.tool!r} is not registered"])
    cat = CATEGORIES.get(p.category)
    if cat is None:
        return PolicyDecision(False, False, [f"unknown category {p.category!r}"])
    if p.category not in adapter.metadata.categories:
        return PolicyDecision(False, False, [f"{p.tool} does not implement {p.category}"])
    if p.category not in assessment_categories:
        return PolicyDecision(False, False, [f"{p.category} was not selected for this assessment"])
    try:
        guard.check_active()
        guard.check_category(p.category)
        # The operating mode comes from the signed scope, never from the proposal or the client.
        guard.check_task_mode(category=p.category, tool=p.tool, identity_count=identity_count,
                              test_mode=cat.mode.value)
        asset = guard.asset(p.asset_id)
    except ScopeViolation as exc:
        return PolicyDecision(False, False, [exc.reason])
    if knowledge_mode is not None:
        problems = combination_problems(guard.snapshot.assessment_mode, knowledge_mode) + knowledge_violations(
            knowledge_mode, category=p.category, identity_count=identity_count)
        if problems:
            return PolicyDecision(False, False, problems)
    agent_problem = agent_permission_problem(p.agent, p.tool, p.category)
    if agent_problem:
        return PolicyDecision(False, False, [agent_problem])
    if guard.is_black_box:
        forbidden = sorted(k for k in p.params if k in BLACK_BOX_FORBIDDEN_PARAMS)
        if forbidden:
            return PolicyDecision(False, False, [f"parameters {', '.join(forbidden)} are not permitted in "
                                                 "External Discovery mode"])
    if asset["type"] not in cat.target_types or asset["type"] not in adapter.metadata.target_types:
        return PolicyDecision(False, False, [f"{p.category} does not apply to {asset['type']} assets"])
    if asset["type"] in URL_TARGET_TYPES:
        try:
            guard.check_url(p.target)  # includes DNS resolution and private-network checks
        except ScopeViolation as exc:
            return PolicyDecision(False, False, [f"target out of scope: {exc.reason}"])
        for key in ("protected_url", "logout_url", "login_url"):
            if p.params.get(key):
                try:
                    guard.check_url(p.params[key], resolve=False)
                except ScopeViolation as exc:
                    return PolicyDecision(False, False, [f"{key} out of scope: {exc.reason}"])
        for c in p.params.get("canaries", []):
            for u in (c.get("resource_url"), (c.get("create_request") or {}).get("url"),
                      (c.get("read_url_template") or "").replace("{id}", "0"),
                      (c.get("cleanup_url_template") or "").replace("{id}", "0")):
                if u:
                    try:
                        guard.check_url(u, resolve=False)
                    except ScopeViolation as exc:
                        return PolicyDecision(False, False, [f"canary URL out of scope: {exc.reason}"])
    if cat.requires_identity and identity_count == 0 and p.category != "auth.session":
        return PolicyDecision(False, False, [f"{p.category} requires at least one approved test identity"])
    requires_approval = cat.mode == Mode.intrusive
    if requires_approval:
        reasons.append(f"{cat.label} is intrusive ({cat.description}) - human approval required")
    if environment == "production" and cat.mode == Mode.safe_active and p.category in ("data.exposure",):
        requires_approval = True
        reasons.append("creating synthetic records in production requires approval")
    available = tool_health.get(p.tool, True)
    if not available:
        reasons.append(f"{adapter.metadata.display_name} is not installed in the scanner image")
    reasons.append("in scope; category authorized; target validated")
    return PolicyDecision(True, requires_approval, reasons, tool_available=available)
