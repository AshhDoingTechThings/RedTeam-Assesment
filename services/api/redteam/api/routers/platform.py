"""Dashboard, catalogs, tool integrations health, agent registry, audit logs, notifications, monitoring."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redteam.agents.specialists import ALL_AGENTS
from redteam.api.deps import OrgContext, client_ip, get_db, get_or_404, principal, require
from redteam.api.schemas import MonitoringIn, MonitoringOut
from redteam.audit.log import record as audit
from redteam.audit.log import verify_chain
from redteam.db.base import utcnow
from redteam.db.models import (
    AgentRun,
    AgentTask,
    Approval,
    ApprovalStatus,
    Assessment,
    Asset,
    AuditLog,
    Authorization,
    Finding,
    FindingStatus,
    MonitoringSchedule,
    Notification,
    Project,
)
from redteam.integrations.registry import get_registry
from redteam.policy.catalog import CATEGORIES

router = APIRouter(prefix="/api/v1", tags=["platform"])


@router.get("/catalog/categories")
def categories(_=Depends(principal)) -> list[dict]:
    return [{"key": c.key, "label": c.label, "mode": c.mode.value, "target_types": list(c.target_types),
             "description": c.description, "references": list(c.references), "requires_identity": c.requires_identity}
            for c in CATEGORIES.values()]


@router.get("/catalog/tools")
def tools(_=Depends(principal)) -> list[dict]:
    return [a.describe() for a in get_registry().all()]


@router.get("/catalog/agents")
def agents(_=Depends(principal)) -> list[dict]:
    chief = {"key": "chief", "name": "Chief Security Intelligence Agent", "categories": [],
             "description": "Plans the assessment, prioritizes tasks (LLM-assisted when configured), delegates to "
                            "specialists through the policy engine, tracks state and coordinates the final report."}
    return [chief] + [a.describe() for a in ALL_AGENTS]
