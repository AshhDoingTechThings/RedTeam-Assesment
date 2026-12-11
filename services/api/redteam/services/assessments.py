"""Assessment lifecycle: launch, execution hand-off, cancellation, approvals and retests."""
from __future__ import annotations

import logging
import threading
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redteam.audit.log import record as audit
from redteam.config import get_settings
from redteam.coord import limiter
from redteam.db.base import utcnow
from redteam.db.models import (
    AgentTask,
    Approval,
    ApprovalStatus,
    Assessment,
    AssessmentStatus,
    Asset,
    AssetType,
    Authorization,
    Finding,
    FindingStatus,
    TaskStatus,
    TestIdentity,
)
from redteam.net.control import ControlChannel
from redteam.net.guard import BlockedDestination, resolve_and_check
from redteam.orchestrator.graph import load_guard
from redteam.scope.guard import ScopeViolation

log = logging.getLogger(__name__)


class AssessmentError(ValueError):
    pass


class AssessmentRateLimited(AssessmentError):
    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = retry_after


def create_assessment(db: Session, *, auth: Authorization, name: str, objective: str, categories: list[str],
                      identity_ids: list[str], user_id: uuid.UUID, retest_of: uuid.UUID | None = None,
                      knowledge_mode: str | None = None) -> Assessment:
    """Authorized Adversarial Testing under a signed authorization record, at the requested knowledge level
    (inferred from the categories and identities used when the caller does not say)."""
    from redteam.policy.modes import KnowledgeMode, infer_knowledge, knowledge_violations

    try:
        knowledge = KnowledgeMode(knowledge_mode) if knowledge_mode else infer_knowledge(categories, len(identity_ids))
    except ValueError as exc:
        raise AssessmentError(f"unknown knowledge mode {knowledge_mode!r}") from exc
    problems = [p for c in categories for p in knowledge_violations(knowledge, category=c)]
    problems += knowledge_violations(knowledge, identity_count=len(identity_ids))
    if problems:
        raise AssessmentError("; ".join(dict.fromkeys(problems)))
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
    a = Assessment(org_id=auth.org_id, project_id=auth.project_id, authorization_id=auth.id,
                   assessment_mode="authorized_full", authorization_scope="authorized_adversarial",
                   knowledge_mode=knowledge.value, name=name[:200],
                   objective=objective[:4000], categories=sorted(set(categories)), identity_ids=[str(i) for i in ids],
                   requested_by=user_id, status=AssessmentStatus.queued, retest_of_id=retest_of)
    db.add(a)
    db.flush()
    return a


BLACK_BOX_ACKNOWLEDGEMENT = (
    "I understand this External Black Box assessment performs only passive, non-invasive observation of publicly "
    "available information about this target. It will not attempt authentication bypass, credential guessing, "
    "exploitation, restriction or WAF evasion, or retrieval of private data, and its results are indicators that "
    "require owner-authorized validation.")
# Requests to these locations are refused by the scope guard itself in Black Box mode, whatever an engine,
# a crawled link or a planner asks for: the platform records such locations as indicators, it never fetches them.
BLACK_BOX_EXCLUDED_PATHS = (
    "/.git", "/.env", "/.svn", "/.hg", "/.aws", "/.ssh", "/.DS_Store", "/.htpasswd", "/.npmrc", "/.docker",
    "/backup", "/backups", "/bak", "/dump", "/db", "/database", "/sql", "/private", "/internal", "/admin",
    "/administrator", "/wp-admin", "/phpmyadmin", "/server-status", "/server-info", "/actuator", "/debug",
    "/console", "/config", "/secrets", "/credentials", "/uploads/private",
    "*.sql", "*.sql.gz", "*.bak", "*.backup", "*.dump", "*.db", "*.sqlite", "*.sqlite3", "*.env", "*.pem",
    "*.key", "*.p12", "*.pfx", "*.kdbx", "*.tar", "*.tar.gz", "*.tgz", "*.zip", "*.7z", "*.rar", "*.old",
    "*.swp", "*~", "*.log", "*.ini", "*.cfg", "*.conf", "*.yml", "*.yaml", "*.toml", "*.properties",
)
BLACK_BOX_VALID_HOURS = 24


def _black_box_cidrs() -> list[str]:
    s = get_settings()
    return list(s.black_box_lab_cidrs) if s.environment in ("development", "test") else []


def create_black_box_assessment(db: Session, *, asset: Asset, name: str, objective: str, categories: list[str],
                                user_id: uuid.UUID, acknowledged: bool) -> Assessment:
    """External Black Box: no ownership verification, no authorization record, passive engines only. The server
    synthesizes and signs the narrowest possible scope (one host, read-only budget, robots honoured) so the same
    guard, policy engine and signed-job pipeline enforce it."""
    from redteam.policy.modes import BLACK_BOX_CATEGORIES, AssessmentMode, policy
    from redteam.scope.context import sign_black_box_context

    if not acknowledged:
        raise AssessmentError("acknowledge the External Discovery (Black Box) limitations to continue")
    if asset.asset_type not in (AssetType.web_application, AssetType.api):
        raise AssessmentError("External Discovery assessments apply to web applications and APIs only")
    parts = urlsplit(asset.identifier)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        raise AssessmentError("asset identifier must be an http(s) URL without credentials")
    cats = sorted(set(categories or BLACK_BOX_CATEGORIES))
    outside = [c for c in cats if c not in BLACK_BOX_CATEGORIES]
    if outside:
        raise AssessmentError(f"not available in External Discovery mode: {', '.join(outside)} - these require an "
                              "Authorized Full assessment with verified ownership")
    lab = _black_box_cidrs()
    try:
        resolve_and_check(host, lab)
    except BlockedDestination as exc:
        raise AssessmentError(f"target is not a public internet resource ({exc.reason}); private or internal "
                              "targets need an Authorized Full assessment with a private-network integration") from exc
    settings = get_settings()
    day_ago = utcnow() - timedelta(hours=24)
    started_today = db.execute(select(func.count(Assessment.id)).where(
        Assessment.org_id == asset.org_id, Assessment.assessment_mode == AssessmentMode.external_black_box.value,
        Assessment.created_at >= day_ago)).scalar_one()
    if started_today >= settings.black_box_daily_limit_per_org:
        raise AssessmentRateLimited("daily External Discovery limit reached for this organization", 3600)
    target_window = limiter.check(f"blackbox:target:{host}", settings.black_box_hourly_limit_per_target, 3600)
    if not target_window.allowed:
        raise AssessmentRateLimited("this target was assessed recently; try again later",
                                    target_window.retry_after)
    p = policy(AssessmentMode.external_black_box)
    a_id, now = uuid.uuid4(), utcnow()
    snapshot: dict[str, Any] = {
        "authorization_id": str(a_id), "assessment_mode": AssessmentMode.external_black_box.value,
        "authorization_scope": "external_discovery", "knowledge_mode": "black_box",
        "org_id": str(asset.org_id), "project_id": str(asset.project_id), "environment": "production",
        "assets": [{"id": str(asset.id), "type": asset.asset_type.value, "identifier": asset.identifier,
                    "name": asset.name, "criticality": asset.criticality.value, "attributes": {}}],
        "allowed_hosts": [host], "allowed_ports": [parts.port] if parts.port else [],
        "allowed_path_prefixes": ["/"], "excluded_paths": list(BLACK_BOX_EXCLUDED_PATHS),
        "allowed_categories": cats, "max_requests_per_second": p.max_requests_per_second,
        "max_concurrency": p.max_concurrency, "max_requests_total": p.max_requests_total,
        "allow_private_network": bool(lab), "private_cidrs": lab,
        "valid_from": now.isoformat(), "expires_at": (now + timedelta(hours=BLACK_BOX_VALID_HOURS)).isoformat(),
        "acknowledged_at": now.isoformat(), "requested_by": str(user_id),
    }
    statement = f"External Black Box passive assessment of {host}. Acknowledgement: {BLACK_BOX_ACKNOWLEDGEMENT}"
    a = Assessment(id=a_id, org_id=asset.org_id, project_id=asset.project_id, authorization_id=None,
                   assessment_mode=AssessmentMode.external_black_box.value,
                   authorization_scope="external_discovery", knowledge_mode="black_box",
                   scope_context=sign_black_box_context(snapshot, statement, str(user_id)), target_host=host,
                   name=name[:200], objective=objective[:4000], categories=cats, identity_ids=[],
                   requested_by=user_id, status=AssessmentStatus.queued)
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
