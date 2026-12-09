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


@router.get("/orgs/{org_id}/dashboard")
def dashboard(ctx: OrgContext = Depends(require("org:read")), db: Session = Depends(get_db)) -> dict:
    org = ctx.org_id
    findings = db.execute(select(Finding).where(Finding.org_id == org)).scalars().all()
    open_f = [f for f in findings if f.status in (FindingStatus.open, FindingStatus.in_remediation)]
    since = utcnow() - timedelta(days=30)
    trend: dict[str, Counter] = {}
    for f in findings:
        fs = f.first_seen if f.first_seen.tzinfo else f.first_seen.replace(tzinfo=since.tzinfo)
        if fs >= since:
            trend.setdefault(fs.date().isoformat(), Counter())[f.severity.value] += 1
    assessments = db.execute(select(Assessment).where(Assessment.org_id == org)
                             .order_by(Assessment.created_at.desc()).limit(10)).scalars().all()
    pending = db.execute(select(func.count(Approval.id)).where(Approval.org_id == org,
                                                               Approval.status == ApprovalStatus.pending)).scalar()
    running = db.execute(select(func.count(Assessment.id)).where(
        Assessment.org_id == org, Assessment.status.in_(["running", "queued"]))).scalar()
    return {
        "counts": {
            "projects": db.execute(select(func.count(Project.id)).where(Project.org_id == org)).scalar(),
            "assets": db.execute(select(func.count(Asset.id)).where(Asset.org_id == org)).scalar(),
            "verified_assets": db.execute(select(func.count(Asset.id)).where(
                Asset.org_id == org, Asset.verification_status == "verified")).scalar(),
            "open_findings": len(open_f),
            "confirmed_findings": sum(1 for f in open_f if f.verification.value == "confirmed"),
            "running_assessments": running, "pending_approvals": pending,
            "active_authorizations": db.execute(select(func.count(Authorization.id)).where(
                Authorization.org_id == org, Authorization.revoked_at.is_(None),
                Authorization.expires_at > utcnow())).scalar()},
        "severity": dict(Counter(f.severity.value for f in open_f)),
        "verification": dict(Counter(f.verification.value for f in open_f)),
        "by_category": dict(Counter(f.category for f in open_f).most_common(12)),
        "trend": [{"date": d, **c} for d, c in sorted(trend.items())],
        "top_risks": [{"id": str(f.id), "title": f.title, "severity": f.severity.value, "risk_score": f.risk_score,
                       "verification": f.verification.value}
                      for f in sorted(open_f, key=lambda x: -x.risk_score)[:8]],
        "recent_assessments": [{"id": str(a.id), "name": a.name, "status": a.status.value,
                                "created_at": a.created_at.isoformat(), "request_count": a.request_count}
                               for a in assessments],
    }


@router.get("/orgs/{org_id}/agent-runs")
def agent_runs(ctx: OrgContext = Depends(require("assessment:read")), db: Session = Depends(get_db)) -> list[dict]:
    runs = db.execute(select(AgentRun).where(AgentRun.org_id == ctx.org_id)
                      .order_by(AgentRun.started_at.desc()).limit(50)).scalars().all()
    out = []
    for r in runs:
        counts = Counter(t.agent for t in db.execute(select(AgentTask).where(AgentTask.agent_run_id == r.id)).scalars())
        out.append({"id": str(r.id), "assessment_id": str(r.assessment_id), "status": r.status, "phase": r.phase,
                    "llm_provider": r.llm_provider, "tasks_by_agent": dict(counts),
                    "started_at": r.started_at.isoformat(),
                    "finished_at": r.finished_at.isoformat() if r.finished_at else None})
    return out


@router.get("/orgs/{org_id}/audit-logs")
def audit_logs(action: str | None = None, before: int | None = None, ctx: OrgContext = Depends(require("audit:read")),
               db: Session = Depends(get_db)) -> list[dict]:
    q = select(AuditLog).where(AuditLog.org_id == ctx.org_id)
    if action:
        q = q.where(AuditLog.action.startswith(action))
    if before:
        q = q.where(AuditLog.id < before)
    rows = db.execute(q.order_by(AuditLog.id.desc()).limit(200)).scalars().all()
    return [{"id": r.id, "seq": r.seq, "at": r.created_at.isoformat(), "actor_type": r.actor_type,
             "actor": r.actor_id, "action": r.action, "resource_type": r.resource_type,
             "resource_id": r.resource_id, "ip": r.ip, "details": r.details, "hash": r.hash} for r in rows]
