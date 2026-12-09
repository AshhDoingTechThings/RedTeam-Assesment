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
