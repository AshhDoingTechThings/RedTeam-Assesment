"""Operator console: live view of every active engagement and the organization-wide emergency stop."""
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redteam.api.deps import OrgContext, client_ip, get_db, require
from redteam.audit.log import record as audit
from redteam.db.base import utcnow
from redteam.db.models import (
    AgentRun,
    AgentTask,
    Approval,
    ApprovalStatus,
    Assessment,
    AssessmentStatus,
    AuditLog,
    Evidence,
    Finding,
    ScanRun,
    TaskStatus,
)
from redteam.evidence.tiers import evidence_tier
from redteam.net.control import ControlChannel
from redteam.policy.modes import KNOWLEDGE_LABELS, SCOPE_LABELS, parse_knowledge, parse_scope
from redteam.scope.context import load_assessment_guard
from redteam.scope.guard import ScopeViolation
from redteam.services.assessments import AssessmentError, cancel

router = APIRouter(prefix="/api/v1/orgs/{org_id}/operator", tags=["operator"])

ACTIVE = (AssessmentStatus.queued, AssessmentStatus.running, AssessmentStatus.awaiting_approval)


def _authorization_status(db: Session, a: Assessment) -> dict:
    try:
        guard, _ = load_assessment_guard(db, a)
        guard.check_active()
        snap = guard.snapshot
        return {"state": "valid", "expires_at": snap.expires_at, "signature_valid": True,
                "allowed_hosts": list(snap.allowed_hosts), "categories": list(snap.allowed_categories),
                "rate_limit_rps": snap.max_requests_per_second, "request_budget": snap.max_requests_total,
                "max_concurrency": snap.max_concurrency}
    except ScopeViolation as exc:
        state = "expired" if "expired" in exc.reason else "revoked" if "revoked" in exc.reason else "invalid"
        return {"state": state, "detail": exc.reason, "signature_valid": "signature" not in exc.reason}


def _engagement(db: Session, a: Assessment) -> dict:
    run = db.execute(select(AgentRun).where(AgentRun.assessment_id == a.id)
                     .order_by(AgentRun.started_at.desc())).scalars().first()
    tasks = db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id)).scalars().all()
    running = [t for t in tasks if t.status == TaskStatus.running]
    findings = db.execute(select(Finding).where(Finding.last_assessment_id == a.id)).scalars().all()
    ev = dict(db.execute(select(Evidence.finding_id, func.count(Evidence.id)).where(
        Evidence.assessment_id == a.id).group_by(Evidence.finding_id)).all())
    tiers = Counter(evidence_tier({"verification": f.verification.value, "type_key": f.type_key,
                                   "exposure_class": f.exposure_class.value if f.exposure_class else None,
                                   "evidence_count": int(ev.get(f.id, 0)), "has_evidence": bool(ev.get(f.id))})
                    for f in findings)
    scans = db.execute(select(ScanRun).where(ScanRun.assessment_id == a.id)).scalars().all()
    now = datetime.now(UTC)
    seconds = sum(((s.finished_at or now) - s.started_at).total_seconds() for s in scans if s.started_at)
    pending = db.execute(select(func.count(Approval.id)).where(Approval.assessment_id == a.id,
                                                               Approval.status == ApprovalStatus.pending)).scalar_one()
    auth = _authorization_status(db, a)
    return {
        "id": str(a.id), "name": a.name, "status": a.status.value, "status_detail": a.status_detail,
        "phase": run.phase if run else "queued", "planner": run.llm_provider if run else None,
        "authorization_scope": parse_scope(a.authorization_scope).value,
        "authorization_scope_label": SCOPE_LABELS[parse_scope(a.authorization_scope)],
        "knowledge_mode": parse_knowledge(a.knowledge_mode).value,
        "knowledge_mode_label": KNOWLEDGE_LABELS[parse_knowledge(a.knowledge_mode)],
        "target": a.target_host or ", ".join(auth.get("allowed_hosts", [])),
        "authorization": auth,
        "agents": dict(Counter(t.agent for t in tasks)),
        "running_tools": [{"task_id": str(t.id), "agent": t.agent, "tool": t.tool, "category": t.category,
                           "target": t.target, "started_at": t.started_at.isoformat() if t.started_at else None}
                          for t in running],
        "tasks": dict(Counter(t.status.value for t in tasks)),
        "findings": {"total": len(findings), "by_tier": dict(tiers),
                     "by_severity": dict(Counter(f.severity.value for f in findings))},
        "evidence_items": int(sum(ev.values())),
        "resources": {"requests_used": a.request_count, "request_budget": auth.get("request_budget"),
                      "scan_runs": len(scans), "scan_seconds": round(seconds, 1)},
        "pending_approvals": int(pending),
        "started_at": a.started_at.isoformat() if a.started_at else None,
    }


@router.get("/console")
def console(ctx: OrgContext = Depends(require("assessment:read")), db: Session = Depends(get_db)) -> dict:
    active = db.execute(select(Assessment).where(Assessment.org_id == ctx.org_id, Assessment.status.in_(ACTIVE))
                        .order_by(Assessment.created_at.desc()).limit(50)).scalars().all()
    ids = [str(a.id) for a in active]
    task_ids = [str(t) for t in db.execute(select(AgentTask.id).where(
        AgentTask.assessment_id.in_([a.id for a in active]))).scalars()] if active else []
    logs = db.execute(select(AuditLog).where(AuditLog.org_id == ctx.org_id,
                                             AuditLog.resource_id.in_([*ids, *task_ids]))
                      .order_by(AuditLog.id.desc()).limit(100)).scalars().all() if active else []
    approvals = db.execute(select(Approval).where(Approval.org_id == ctx.org_id,
                                                  Approval.status == ApprovalStatus.pending)).scalars().all()
    return {
        "generated_at": utcnow().isoformat(),
        "engagements": [_engagement(db, a) for a in active],
        "approval_requests": [{"id": str(x.id), "assessment_id": str(x.assessment_id),
                               "task_id": str(x.agent_task_id), "agent": x.requested_by_agent, "reason": x.reason,
                               "created_at": x.created_at.isoformat()} for x in approvals],
        "execution_log": [{"id": r.id, "at": r.created_at.isoformat(), "actor": f"{r.actor_type}:{r.actor_id}",
                           "action": r.action, "resource_id": r.resource_id, "details": r.details} for r in logs],
        "can_emergency_stop": "operator:emergency_stop" in ctx.permissions,
    }


@router.post("/emergency-stop")
def emergency_stop(request: Request, ctx: OrgContext = Depends(require("operator:emergency_stop")),
                   db: Session = Depends(get_db)) -> dict:
    """Cancel every queued, running or approval-pending assessment of the organization immediately. Running
    scanner jobs observe the cancellation flag between requests and stop; nothing is resumed automatically."""
    active = db.execute(select(Assessment).where(Assessment.org_id == ctx.org_id,
                                                 Assessment.status.in_(ACTIVE))).scalars().all()
    stopped = []
    for a in active:
        try:
            cancel(db, a, ctx.user_id, client_ip(request))
            stopped.append(str(a.id))
        except AssessmentError:
            ControlChannel().cancel(str(a.id))  # finished meanwhile: still raise the flag for any straggler
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="operator.emergency_stop",
          resource_type="organization", resource_id=ctx.org_id, ip=client_ip(request),
          details={"cancelled": stopped, "count": len(stopped)})
    db.commit()
    return {"cancelled": stopped, "count": len(stopped)}
