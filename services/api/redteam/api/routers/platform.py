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


@router.get("/catalog/modes")
def modes(_=Depends(principal)) -> dict:
    """What each authorization scope and knowledge mode permits, served from the policy itself so the portal never
    shows limits that differ from what the server enforces."""
    from redteam.config import get_settings
    from redteam.policy.modes import (
        BLACK_BOX_CATEGORIES,
        CATEGORY_MIN_KNOWLEDGE,
        KNOWLEDGE_LABELS,
        SCOPE_LABELS,
        AssessmentMode,
        policy,
    )
    from redteam.services.assessments import (
        BLACK_BOX_ACKNOWLEDGEMENT,
        BLACK_BOX_EXCLUDED_PATHS,
        BLACK_BOX_VALID_HOURS,
    )

    s, p = get_settings(), policy(AssessmentMode.external_black_box)
    return {
        "scopes": [{"key": k.value, "label": v} for k, v in SCOPE_LABELS.items()],
        "knowledge_modes": [{"key": k.value, "label": v} for k, v in KNOWLEDGE_LABELS.items()],
        "category_min_knowledge": {c: str(k) for c, k in CATEGORY_MIN_KNOWLEDGE.items()},
        "external_discovery": {
            "acknowledgement": BLACK_BOX_ACKNOWLEDGEMENT, "categories": sorted(BLACK_BOX_CATEGORIES),
            "excluded_paths": list(BLACK_BOX_EXCLUDED_PATHS), "asset_types": ["web_application", "api"],
            "rate_limit_rps": p.max_requests_per_second, "request_budget": p.max_requests_total,
            "max_concurrency": p.max_concurrency, "validity_hours": BLACK_BOX_VALID_HOURS,
            "daily_limit_per_org": s.black_box_daily_limit_per_org,
            "hourly_limit_per_target": s.black_box_hourly_limit_per_target,
        },
    }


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


@router.get("/orgs/{org_id}/audit-logs/verify")
def audit_verify(ctx: OrgContext = Depends(require("audit:read")), db: Session = Depends(get_db)) -> dict:
    return verify_chain(db, ctx.org_id)


@router.get("/orgs/{org_id}/notifications")
def notifications(ctx: OrgContext = Depends(require("org:read")), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.execute(select(Notification).where(Notification.org_id == ctx.org_id)
                      .order_by(Notification.created_at.desc()).limit(50)).scalars().all()
    return [{"id": str(n.id), "kind": n.kind, "title": n.title, "body": n.body, "link": n.link,
             "read": n.read_at is not None, "created_at": n.created_at.isoformat()} for n in rows]


@router.post("/orgs/{org_id}/notifications/read-all", status_code=204)
def read_all(ctx: OrgContext = Depends(require("org:read")), db: Session = Depends(get_db)) -> None:
    for n in db.execute(select(Notification).where(Notification.org_id == ctx.org_id,
                                                   Notification.read_at.is_(None))).scalars():
        n.read_at = utcnow()


@router.get("/orgs/{org_id}/monitoring", response_model=list[MonitoringOut])
def list_monitoring(ctx: OrgContext = Depends(require("assessment:read")), db: Session = Depends(get_db)):
    return db.execute(select(MonitoringSchedule).where(MonitoringSchedule.org_id == ctx.org_id)).scalars().all()


@router.post("/orgs/{org_id}/projects/{project_id}/monitoring", response_model=MonitoringOut, status_code=201)
def create_monitoring(project_id: uuid.UUID, body: MonitoringIn, request: Request,
                      ctx: OrgContext = Depends(require("monitoring:write")), db: Session = Depends(get_db)):
    auth = get_or_404(db, Authorization, body.authorization_id, ctx.org_id)
    if auth.project_id != project_id:
        raise HTTPException(422, "authorization belongs to another project")
    bad = [c for c in body.categories if c not in auth.scope_snapshot.get("allowed_categories", [])]
    if bad or any(CATEGORIES[c].mode.value == "intrusive" for c in body.categories if c in CATEGORIES):
        raise HTTPException(422, "monitoring may only use authorized, non-intrusive categories")
    s = MonitoringSchedule(org_id=ctx.org_id, project_id=project_id, authorization_id=auth.id, name=body.name,
                           categories=body.categories, identity_ids=[str(i) for i in body.identity_ids],
                           interval_hours=body.interval_hours, next_run_at=utcnow(), created_by=ctx.user_id)
    db.add(s)
    db.flush()
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="monitoring.created",
          resource_type="monitoring_schedule", resource_id=s.id, ip=client_ip(request),
          details={"interval_hours": body.interval_hours})
    return s


@router.post("/orgs/{org_id}/monitoring/{schedule_id}/toggle", response_model=MonitoringOut)
def toggle_monitoring(schedule_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require("monitoring:write")),
                      db: Session = Depends(get_db)):
    s = get_or_404(db, MonitoringSchedule, schedule_id, ctx.org_id)
    s.enabled = not s.enabled
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="monitoring.toggled",
          resource_type="monitoring_schedule", resource_id=s.id, ip=client_ip(request), details={"enabled": s.enabled})
    return s

