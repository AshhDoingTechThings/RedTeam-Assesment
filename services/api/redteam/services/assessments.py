"""Assessment lifecycle: launch, execution hand-off, cancellation, approvals and retests."""
from __future__ import annotations

import logging
import threading
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.audit.log import record as audit
from redteam.config import get_settings
from redteam.db.base import utcnow
from redteam.db.models import (
    AgentTask,
    Approval,
    ApprovalStatus,
    Assessment,
    AssessmentStatus,
    Authorization,
    Finding,
    FindingStatus,
    TaskStatus,
    TestIdentity,
)
from redteam.net.control import ControlChannel
from redteam.orchestrator.graph import load_guard
from redteam.scope.guard import ScopeViolation

log = logging.getLogger(__name__)


class AssessmentError(ValueError):
    pass


def create_assessment(db: Session, *, auth: Authorization, name: str, objective: str, categories: list[str],
                      identity_ids: list[str], user_id: uuid.UUID, retest_of: uuid.UUID | None = None) -> Assessment:
    try:
        guard = load_guard(auth)
        guard.check_active()
    except ScopeViolation as exc:
        raise AssessmentError(f"authorization is not usable: {exc.reason}") from exc
    if not categories:
        raise AssessmentError("select at least one test category")
    not_allowed = [c for c in categories if c not in guard.snapshot.allowed_categories]
    if not_allowed:
        raise AssessmentError(f"categories not covered by the authorization: {', '.join(not_allowed)}")
    ids = [uuid.UUID(i) for i in identity_ids]
    if ids:
        found = db.execute(select(TestIdentity.id).where(TestIdentity.id.in_(ids),
                                                         TestIdentity.project_id == auth.project_id,
                                                         TestIdentity.active.is_(True))).scalars().all()
        if len(found) != len(ids):
            raise AssessmentError("one or more test identities do not belong to this project")
    a = Assessment(org_id=auth.org_id, project_id=auth.project_id, authorization_id=auth.id, name=name[:200],
                   objective=objective[:4000], categories=sorted(set(categories)), identity_ids=[str(i) for i in ids],
                   requested_by=user_id, status=AssessmentStatus.queued, retest_of_id=retest_of)
    db.add(a)
    db.flush()
    return a


def enqueue(assessment_id: uuid.UUID, *, resume: bool = False) -> None:
    """Hand off to the orchestrator: Celery in staging/production, a background thread in inline mode."""
    mode = get_settings().execution_mode
    if mode == "celery":
        from redteam.workers.tasks import resume_assessment, run_assessment

        (resume_assessment if resume else run_assessment).delay(str(assessment_id))
        return
    if mode == "sync":
        from redteam.orchestrator.graph import Orchestrator

        o = Orchestrator()
        o.resume(assessment_id) if resume else o.start(assessment_id)
        return

    def _run() -> None:
        from redteam.orchestrator.graph import Orchestrator

        try:
            o = Orchestrator()
            o.resume(assessment_id) if resume else o.start(assessment_id)
        except Exception:
            log.exception("inline orchestration failed")

    threading.Thread(target=_run, name=f"assessment-{assessment_id}", daemon=True).start()


def cancel(db: Session, a: Assessment, user_id: uuid.UUID, ip: str = "") -> None:
    if a.status in (AssessmentStatus.completed, AssessmentStatus.failed, AssessmentStatus.cancelled):
        raise AssessmentError(f"assessment already {a.status.value}")
    ControlChannel().cancel(str(a.id))
    was_running = a.status == AssessmentStatus.running
    a.status = AssessmentStatus.cancelled
    a.status_detail = "emergency stop requested" if was_running else "cancelled"
    if not was_running:
        a.completed_at = utcnow()
        for t in db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id, AgentTask.status.in_(
                [TaskStatus.approved, TaskStatus.awaiting_approval, TaskStatus.proposed]))).scalars():
            t.status = TaskStatus.cancelled
    for ap in db.execute(select(Approval).where(Approval.assessment_id == a.id,
                                                Approval.status == ApprovalStatus.pending)).scalars():
        ap.status = ApprovalStatus.expired
    audit(db, org_id=a.org_id, actor_type="user", actor_id=user_id, action="assessment.cancelled",
          resource_type="assessment", resource_id=a.id, ip=ip, details={"was_running": was_running})


def decide(db: Session, approval: Approval, *, approve: bool, user_id: uuid.UUID, comment: str,
           ip: str = "") -> bool:
    """Record a human decision. Returns True when the assessment should be resumed."""
    if approval.status != ApprovalStatus.pending:
        raise AssessmentError("approval already decided")
    task = db.get(AgentTask, approval.agent_task_id)
    a = db.get(Assessment, approval.assessment_id)
    if a.status in (AssessmentStatus.cancelled, AssessmentStatus.completed, AssessmentStatus.failed):
        raise AssessmentError(f"assessment is {a.status.value}")
    approval.status = ApprovalStatus.approved if approve else ApprovalStatus.rejected
    approval.decided_by, approval.decided_at, approval.comment = user_id, utcnow(), comment[:2000]
    task.status = TaskStatus.approved if approve else TaskStatus.rejected
    audit(db, org_id=a.org_id, actor_type="user", actor_id=user_id,
          action="approval.granted" if approve else "approval.rejected", resource_type="agent_task",
          resource_id=task.id, ip=ip, details={"tool": task.tool, "category": task.category, "comment": comment[:200]})
    remaining = db.execute(select(Approval.id).where(Approval.assessment_id == a.id,
                                                     Approval.status == ApprovalStatus.pending)).first()
    return a.status == AssessmentStatus.awaiting_approval and (approve or remaining is None)


def retest_categories(db: Session, original: Assessment) -> list[str]:
    cats = db.execute(select(Finding.category).where(
        Finding.project_id == original.project_id,
        Finding.status.in_([FindingStatus.open, FindingStatus.in_remediation]))).scalars().all()
    wanted = set(cats) & set(original.categories)
    if wanted & {"api.security", "authz.access_control"} and "recon.discovery" in original.categories:
        wanted.add("recon.discovery")
    return sorted(wanted)


def summarize(a: Assessment) -> dict[str, Any]:
    return {"id": str(a.id), "status": a.status.value, "name": a.name}
