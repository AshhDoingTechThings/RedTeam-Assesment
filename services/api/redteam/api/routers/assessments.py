"""Assessments (Red Team Operations), agent tasks, approvals, cancellation and retests."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.api.deps import OrgContext, client_ip, get_db, get_or_404, require
from redteam.api.schemas import ApprovalOut, AssessmentIn, AssessmentOut, DecisionIn, TaskOut
from redteam.audit.log import record as audit
from redteam.db.models import (
    AgentRun,
    AgentTask,
    Approval,
    ApprovalStatus,
    Assessment,
    AuditLog,
    Authorization,
)
from redteam.services.assessments import (
    AssessmentError,
    cancel,
    create_assessment,
    decide,
    enqueue,
    retest_categories,
)

router = APIRouter(prefix="/api/v1/orgs/{org_id}", tags=["assessments"])


@router.get("/assessments", response_model=list[AssessmentOut])
def list_assessments(project_id: uuid.UUID | None = None, ctx: OrgContext = Depends(require("assessment:read")),
                     db: Session = Depends(get_db)):
    q = select(Assessment).where(Assessment.org_id == ctx.org_id)
    if project_id:
        q = q.where(Assessment.project_id == project_id)
    return db.execute(q.order_by(Assessment.created_at.desc()).limit(200)).scalars().all()


@router.post("/assessments", response_model=AssessmentOut, status_code=201)
def launch(body: AssessmentIn, request: Request, ctx: OrgContext = Depends(require("assessment:launch")),
           db: Session = Depends(get_db)):
    auth = get_or_404(db, Authorization, body.authorization_id, ctx.org_id)
    try:
        a = create_assessment(db, auth=auth, name=body.name, objective=body.objective, categories=body.categories,
                              identity_ids=[str(i) for i in body.identity_ids], user_id=ctx.user_id)
    except AssessmentError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="assessment.launched",
          resource_type="assessment", resource_id=a.id, ip=client_ip(request),
          details={"categories": a.categories, "authorization": str(auth.id)})
    db.commit()
    enqueue(a.id)
    return a


@router.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: uuid.UUID, ctx: OrgContext = Depends(require("assessment:read")),
                   db: Session = Depends(get_db)) -> dict:
    a = get_or_404(db, Assessment, assessment_id, ctx.org_id)
    tasks = db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id)
                       .order_by(AgentTask.priority.desc(), AgentTask.created_at)).scalars().all()
    approvals = db.execute(select(Approval).where(Approval.assessment_id == a.id)
                           .order_by(Approval.created_at)).scalars().all()
    run = db.execute(select(AgentRun).where(AgentRun.assessment_id == a.id)
                     .order_by(AgentRun.started_at.desc())).scalars().first()
    return {
        "assessment": AssessmentOut.model_validate(a).model_dump(mode="json"),
        "tasks": [TaskOut.model_validate(t).model_dump(mode="json") for t in tasks],
        "approvals": [ApprovalOut.model_validate(x).model_dump(mode="json") for x in approvals],
        "agent_run": None if run is None else {
            "id": str(run.id), "status": run.status, "phase": run.phase, "llm_provider": run.llm_provider,
            "plan_rationale": run.plan_rationale, "coverage": run.state.get("coverage", []),
            "summary": run.state.get("summary"), "started_at": run.started_at.isoformat(),
            "finished_at": run.finished_at.isoformat() if run.finished_at else None},
    }


@router.get("/assessments/{assessment_id}/activity")
def activity(assessment_id: uuid.UUID, after: int = 0, ctx: OrgContext = Depends(require("assessment:read")),
             db: Session = Depends(get_db)) -> list[dict]:
    a = get_or_404(db, Assessment, assessment_id, ctx.org_id)
    task_ids = [str(t) for t in db.execute(select(AgentTask.id).where(AgentTask.assessment_id == a.id)).scalars()]
    rows = db.execute(select(AuditLog).where(AuditLog.org_id == ctx.org_id, AuditLog.id > after,
                                             AuditLog.resource_id.in_([str(a.id), *task_ids]))
                      .order_by(AuditLog.id).limit(500)).scalars().all()
    return [{"id": r.id, "at": r.created_at.isoformat(), "actor_type": r.actor_type, "actor": r.actor_id,
             "action": r.action, "resource_type": r.resource_type, "resource_id": r.resource_id,
             "details": r.details} for r in rows]


@router.post("/assessments/{assessment_id}/cancel", response_model=AssessmentOut)
def cancel_assessment(assessment_id: uuid.UUID, request: Request,
                      ctx: OrgContext = Depends(require("assessment:launch")), db: Session = Depends(get_db)):
    a = get_or_404(db, Assessment, assessment_id, ctx.org_id)
    try:
        cancel(db, a, ctx.user_id, client_ip(request))
    except AssessmentError as exc:
        raise HTTPException(409, str(exc)) from exc
    return a


@router.get("/approvals", response_model=list[ApprovalOut])
def pending_approvals(ctx: OrgContext = Depends(require("assessment:read")), db: Session = Depends(get_db)):
    return db.execute(select(Approval).where(Approval.org_id == ctx.org_id, Approval.status == ApprovalStatus.pending)
                      .order_by(Approval.created_at)).scalars().all()


@router.post("/approvals/{approval_id}/decision", response_model=ApprovalOut)
def decide_approval(approval_id: uuid.UUID, body: DecisionIn, request: Request,
                    ctx: OrgContext = Depends(require("assessment:approve")), db: Session = Depends(get_db)):
    ap = get_or_404(db, Approval, approval_id, ctx.org_id)
    try:
        should_resume = decide(db, ap, approve=body.approve, user_id=ctx.user_id, comment=body.comment,
                               ip=client_ip(request))
    except AssessmentError as exc:
        raise HTTPException(409, str(exc)) from exc
    db.commit()
    if should_resume:
        enqueue(ap.assessment_id, resume=True)
    return ap


@router.post("/assessments/{assessment_id}/retest", response_model=AssessmentOut, status_code=201)
def retest(assessment_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require("assessment:launch")),
           db: Session = Depends(get_db)):
    original = get_or_404(db, Assessment, assessment_id, ctx.org_id)
    cats = retest_categories(db, original)
    if not cats:
        raise HTTPException(422, "no open findings to retest")
    auth = db.get(Authorization, original.authorization_id)
    try:
        a = create_assessment(db, auth=auth, name=f"Retest: {original.name}", objective="Verify remediation",
                              categories=cats, identity_ids=list(original.identity_ids), user_id=ctx.user_id,
                              retest_of=original.id)
    except AssessmentError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="assessment.retest_launched",
          resource_type="assessment", resource_id=a.id, ip=client_ip(request), details={"of": str(original.id)})
    db.commit()
    enqueue(a.id)
    return a
