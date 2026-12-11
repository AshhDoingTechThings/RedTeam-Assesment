"""AI Security Orchestrator - the Chief Security Intelligence Agent's workflow, implemented as a LangGraph
state machine with persistent state in PostgreSQL and human approval checkpoints.

    START -> plan -> dispatch --(recon finished)--> plan -> dispatch -> verify -> remediate -> finalize -> END
             (resume after approval enters at dispatch)

Every node opens its own transaction, so progress survives worker crashes; ``recover`` resumes runs."""
from __future__ import annotations

import base64
import logging
import uuid
from collections.abc import Callable
from typing import Any, TypedDict
from urllib.parse import urljoin

from langgraph.graph import END, START, StateGraph
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from redteam.agents.specialists import SPECIALISTS, PlanningContext
from redteam.audit.log import record as audit
from redteam.config import get_settings
from redteam.db.base import system_session, utcnow
from redteam.db.models import (
    AgentRun,
    AgentTask,
    Approval,
    ApprovalStatus,
    Assessment,
    AssessmentStatus,
    Asset,
    AttackSurfaceItem,
    Authorization,
    CanaryResource,
    Finding,
    FindingStatus,
    FindingVerification,
    Integration,
    Notification,
    RemediationStatus,
    RemediationTask,
    ScanRun,
    TaskStatus,
    TestIdentity,
)
from redteam.findings.service import ingest_result
from redteam.integrations.registry import get_registry
from redteam.knowledge.catalog import get_type
from redteam.net.control import ControlChannel
from redteam.orchestrator.llm import LLMGateway
from redteam.policy.catalog import CATEGORIES
from redteam.policy.engine import TaskProposal, evaluate
from redteam.scope.context import authorization_payload, load_assessment_guard
from redteam.scope.guard import ScopeGuard, ScopeViolation, guard_from_record
from redteam.security.redaction import redact_text
from redteam.security.vault import SecretUnavailable, release_secret
from redteam.storage.objects import get_store
from redteam.workers.jobs import JobRejected, build_job, execute_job

log = logging.getLogger(__name__)

IDENTITY_CATEGORIES = {"auth.session", "auth.session_invalidation", "authz.access_control", "data.exposure",
                       "api.security"}
TERMINAL = {TaskStatus.succeeded, TaskStatus.failed, TaskStatus.rejected, TaskStatus.blocked, TaskStatus.skipped,
            TaskStatus.cancelled}


class RunState(TypedDict, total=False):
    assessment_id: str
    run_id: str
    entry: str
    phase: str
    replan: bool
    rounds: int
    stop: str


JobRunner = Callable[[dict[str, Any]], dict[str, Any]]


def load_guard(auth: Authorization) -> ScopeGuard:  # Full-mode helper kept for callers holding a record
    p = authorization_payload(auth)
    return guard_from_record(p["scope_snapshot"], p["statement"], p["responsible"], p["signature"],
                             revoked=p["revoked"])


class Orchestrator:
    def __init__(self, llm: LLMGateway | None = None, job_runner: JobRunner | None = None):
        self.llm = llm or LLMGateway()
        self.job_runner = job_runner or self._default_runner
        self.control = ControlChannel()
        self._health: dict[str, bool] | None = None
        g = StateGraph(RunState)
        g.add_node("plan", self.plan)
        g.add_node("dispatch", self.dispatch)
        g.add_node("verify", self.verify)
        g.add_node("remediate", self.remediate)
        g.add_node("finalize", self.finalize)
        g.add_conditional_edges(START, lambda s: s.get("entry", "plan"), {"plan": "plan", "dispatch": "dispatch"})
        g.add_conditional_edges("plan", lambda s: "finalize" if s.get("stop") else "dispatch",
                                {"dispatch": "dispatch", "finalize": "finalize"})
        g.add_conditional_edges("dispatch", self._after_dispatch,
                                {"plan": "plan", "verify": "verify", "finalize": "finalize"})
        g.add_node("analyze", self.analyze)
        g.add_edge("verify", "analyze")
        g.add_edge("analyze", "remediate")
        g.add_edge("remediate", "finalize")
        g.add_edge("finalize", END)
        self.graph = g.compile()

    # ------------------------------------------------------------------ entry points
    @staticmethod
    def _default_runner(job: dict[str, Any]) -> dict[str, Any]:
        if get_settings().execution_mode == "celery":
            from redteam.workers.tasks import execute_scan_job

            timeout = get_settings().scanner_job_ttl_seconds + 3600
            return execute_scan_job.apply_async(args=[job], queue="scans").get(timeout=timeout,
                                                                                 disable_sync_subtasks=False)
        return execute_job(job)

    def start(self, assessment_id: uuid.UUID | str) -> RunState:
        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(str(assessment_id)))
            if a is None:
                raise ValueError("assessment not found")
            claimed = db.execute(update(Assessment).where(Assessment.id == a.id,
                                                          Assessment.status == AssessmentStatus.queued)
                                 .values(status=AssessmentStatus.running, started_at=utcnow())).rowcount
            if not claimed:
                return {"assessment_id": str(a.id), "stop": f"not startable from status {a.status.value}"}
            run = AgentRun(org_id=a.org_id, assessment_id=a.id, agent="chief", llm_provider=self.llm.name,
                           phase="recon" if "recon.discovery" in a.categories else "assessment")
            db.add(run)
            db.flush()
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="chief", action="assessment.started",
                  resource_type="assessment", resource_id=a.id, details={"llm_provider": self.llm.name})
            state: RunState = {"assessment_id": str(a.id), "run_id": str(run.id), "entry": "plan",
                               "phase": run.phase, "rounds": 0}
        self.control.clear(str(assessment_id))
        return self._invoke(state)

    def resume(self, assessment_id: uuid.UUID | str) -> RunState:
        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(str(assessment_id)))
            if a is None:
                raise ValueError("assessment not found")
            claimed = db.execute(update(Assessment).where(
                Assessment.id == a.id,
                Assessment.status.in_([AssessmentStatus.awaiting_approval, AssessmentStatus.paused,
                                       AssessmentStatus.running]))
                .values(status=AssessmentStatus.running)).rowcount
            if not claimed:
                return {"assessment_id": str(a.id), "stop": f"not resumable from status {a.status.value}"}
            run = db.execute(select(AgentRun).where(AgentRun.assessment_id == a.id)
                             .order_by(AgentRun.started_at.desc())).scalars().first()
            if run is None:
                raise ValueError("no agent run to resume")
            run.status = "running"
            state: RunState = {"assessment_id": str(a.id), "run_id": str(run.id), "entry": "dispatch",
                               "phase": "assessment", "rounds": int(run.state.get("rounds", 1))}
        return self._invoke(state)

    def _invoke(self, state: RunState) -> RunState:
        try:
            return self.graph.invoke(state)  # type: ignore[return-value]
        except Exception as exc:
            log.exception("orchestration failed")
            with system_session() as db:
                a = db.get(Assessment, uuid.UUID(state["assessment_id"]))
                if a is not None and a.status == AssessmentStatus.running:
                    a.status = AssessmentStatus.failed
                    a.status_detail = f"orchestrator error: {type(exc).__name__}"
                    audit(db, org_id=a.org_id, actor_type="agent", actor_id="chief", action="assessment.failed",
                          resource_type="assessment", resource_id=a.id, details={"error": type(exc).__name__})
            raise

    # ------------------------------------------------------------------ context
    def _tool_health(self) -> dict[str, bool]:
        if self._health is None:
            self._health = {a.metadata.name: a.health_check().available for a in get_registry().all()}
        return self._health

    def _context(self, db: Session, a: Assessment, guard: ScopeGuard, phase: str) -> PlanningContext:
        snap = guard.snapshot
        assets = [dict(x) for x in snap.assets]
        identities = [] if a.knowledge_mode == "black_box" else db.execute(select(TestIdentity).where(
            TestIdentity.project_id == a.project_id, TestIdentity.active.is_(True),
            TestIdentity.id.in_([uuid.UUID(i) for i in a.identity_ids] or [uuid.uuid4()]))).scalars().all()
        ident_ids = {str(i.id) for i in identities}
        canaries: dict[str, list[dict[str, Any]]] = {}
        for c in db.execute(select(CanaryResource).where(CanaryResource.project_id == a.project_id,
                                                         CanaryResource.status != "retired")).scalars():
            if str(c.owner_identity_id) not in ident_ids:
                continue
            canaries.setdefault(str(c.asset_id), []).append({
                "id": str(c.id), "name": c.name, "kind": c.kind, "marker": c.marker, "resource_url": c.resource_url,
                "read_url_template": c.read_url_template, "create_request": c.create_request,
                "cleanup_url_template": c.cleanup_url_template, "owner_identity_id": str(c.owner_identity_id),
                "expected_access": {k: v for k, v in c.expected_access.items() if k in ident_ids or k == "anonymous"},
            })
        ops: dict[str, list[dict[str, Any]]] = {}
        pages: dict[str, list[str]] = {}
        techs: dict[str, list[str]] = {}
        asset_urls = {x["id"]: x["identifier"] for x in assets}
        for s in db.execute(select(AttackSurfaceItem).where(
                AttackSurfaceItem.asset_id.in_([uuid.UUID(x["id"]) for x in assets]))).scalars():
            aid = str(s.asset_id)
            if s.kind == "api_operation":
                ops.setdefault(aid, []).append(s.details)
            elif s.kind == "technology":
                techs.setdefault(aid, []).append(s.location)
            elif s.kind == "route" and "html" in str(s.details.get("content_type", "")) and s.details.get("status") == 200:
                pages.setdefault(aid, []).append(urljoin(asset_urls[aid].rstrip("/") + "/", s.location.lstrip("/")))
        db_creds, cloud_creds = set(), set()
        for x in assets:
            row = db.get(Asset, uuid.UUID(x["id"]))
            if row and row.integration_id:
                integ = db.get(Integration, row.integration_id)
                if integ and integ.credential_ref_id:
                    (db_creds if x["type"] == "database" else cloud_creds).add(x["id"])
        return PlanningContext(phase=phase, categories=list(a.categories), assets=assets,
                               assessment_mode=snap.assessment_mode, technologies=techs,
                               knowledge_mode=a.knowledge_mode,
                               identities=[{"id": str(i.id), "name": i.name, "role_label": i.role_label}
                                           for i in identities], canaries=canaries, api_operations=ops,
                               db_credentials=db_creds, cloud_credentials=cloud_creds, pages=pages)

    # ------------------------------------------------------------------ nodes
    def plan(self, state: RunState) -> RunState:
        phase = state.get("phase", "assessment")
        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(state["assessment_id"]))
            run = db.get(AgentRun, uuid.UUID(state["run_id"]))
            try:
                guard, _ = load_assessment_guard(db, a)
                guard.check_active()
            except ScopeViolation as exc:
                a.status_detail = f"authorization invalid: {exc.reason}"
                return {"stop": exc.reason}
            ctx = self._context(db, a, guard, phase)
            proposals: list[TaskProposal] = []
            for agent in SPECIALISTS:
                if (phase == "recon") != (agent.phase == "recon"):
                    continue
                proposals.extend(agent.propose(ctx))
            existing = {t.catalog_key for t in db.execute(
                select(AgentTask).where(AgentTask.assessment_id == a.id)).scalars()}
            proposals = [p for p in proposals if p.catalog_key not in existing]
            rationale = self._llm_review(db, a, proposals, ctx)
            health = self._tool_health()
            created = 0
            for p in proposals:
                decision = evaluate(p, guard=guard, registry=get_registry(), assessment_categories=a.categories,
                                    identity_count=len(ctx.identities), environment=guard.snapshot.environment,
                                    tool_health=health, knowledge_mode=a.knowledge_mode)
                if decision.allowed and decision.requires_approval and guard.is_black_box:
                    decision.allowed = False  # defence in depth: nothing in Black Box mode may be escalated
                    decision.reasons.insert(0, "approvals are not available in External Discovery mode")
                if not decision.allowed:
                    status = TaskStatus.blocked
                elif p.params.get("_llm_skip") or not decision.tool_available:
                    status = TaskStatus.skipped
                elif decision.requires_approval:
                    status = TaskStatus.awaiting_approval
                else:
                    status = TaskStatus.approved
                skip_reason = p.params.pop("_llm_skip", None)
                if skip_reason:
                    decision.reasons.insert(0, f"chief agent recommended skipping: {str(skip_reason)[:200]}")
                task = AgentTask(org_id=a.org_id, assessment_id=a.id, agent_run_id=run.id,
                                 catalog_key=p.catalog_key, agent=p.agent, tool=p.tool, category=p.category,
                                 assessment_mode=guard.snapshot.assessment_mode, knowledge_mode=a.knowledge_mode,
                                 mode=CATEGORIES[p.category].mode.value, asset_id=uuid.UUID(p.asset_id),
                                 target=p.target, params=p.params, priority=p.priority, rationale=p.rationale,
                                 status=status, requires_approval=decision.requires_approval,
                                 policy_decision=decision.as_dict())
                db.add(task)
                db.flush()
                created += 1
                if status == TaskStatus.awaiting_approval:
                    db.add(Approval(org_id=a.org_id, assessment_id=a.id, agent_task_id=task.id,
                                    requested_by_agent=p.agent, reason="; ".join(decision.reasons)))
                audit(db, org_id=a.org_id, actor_type="agent", actor_id=p.agent, action="task.proposed",
                      resource_type="agent_task", resource_id=task.id,
                      details={"tool": p.tool, "category": p.category, "status": status.value,
                               "policy": decision.reasons[:3], "assessment_mode": guard.snapshot.assessment_mode,
                               "knowledge_mode": a.knowledge_mode})
            run.phase = phase
            if rationale:
                run.plan_rationale = (run.plan_rationale + "\n\n" + rationale).strip()[:20000]
            run.state = {**run.state, "rounds": state.get("rounds", 0) + 1, "phase": phase}
        return {"rounds": state.get("rounds", 0) + 1, "replan": False}

    def _llm_review(self, db: Session, a: Assessment, proposals: list[TaskProposal], ctx: PlanningContext) -> str:
        if not proposals or self.llm.name == "none":
            return ""
        candidates = [{"catalog_key": p.catalog_key, "agent": p.agent, "tool": p.tool, "category": p.category,
                       "mode": CATEGORIES[p.category].mode.value, "default_priority": p.priority,
                       "asset": next((x["name"] for x in ctx.assets if x["id"] == p.asset_id), ""),
                       "rationale": p.rationale} for p in proposals]
        surface = "\n".join(f"{aid}: {len(ops)} API operations" for aid, ops in ctx.api_operations.items())
        surface += "\n" + "\n".join(f"page {u}" for urls in ctx.pages.values() for u in urls[:20])
        review = self.llm.review_plan(objective=a.objective or a.name, candidates=candidates, surface_summary=surface)
        if review is None:
            return ""
        problem = vet_model_text(" ".join([review.rationale, *(t.reason for t in review.tasks),
                                           *(x.reason for x in review.skip)]), self._known_secrets(db, a))
        if problem:
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="chief", action="llm.output_rejected",
                  resource_type="assessment", resource_id=a.id, details={"stage": "plan", "reason": problem})
            return ""
        by_key = {p.catalog_key: p for p in proposals}
        ignored = [t.catalog_key for t in review.tasks if t.catalog_key not in by_key]
        for t in review.tasks:
            if t.catalog_key in by_key:
                by_key[t.catalog_key].priority = t.priority
                by_key[t.catalog_key].rationale = f"{by_key[t.catalog_key].rationale} | Chief: {t.reason}"[:2000]
        for s in review.skip:
            if s.catalog_key in by_key and CATEGORIES[by_key[s.catalog_key].category].key != "recon.discovery":
                by_key[s.catalog_key].params["_llm_skip"] = s.reason
        if ignored:
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="chief", action="llm.output_rejected",
                  resource_type="assessment", resource_id=a.id, details={"unknown_catalog_keys": ignored[:20]})
        return review.rationale

    def dispatch(self, state: RunState) -> RunState:
        aid = uuid.UUID(state["assessment_id"])
        phase = state.get("phase", "assessment")
        while True:
            with system_session() as db:
                a = db.get(Assessment, aid)
                if self.control.is_cancelled(str(aid)) or a.status == AssessmentStatus.cancelled:
                    return {"stop": "cancelled"}
                task = db.execute(select(AgentTask).where(AgentTask.assessment_id == aid,
                                                          AgentTask.status == TaskStatus.approved)
                                  .order_by(AgentTask.priority.desc(), AgentTask.created_at)).scalars().first()
                if task is None:
                    break
                task_id = task.id
                task.status = TaskStatus.running
                task.started_at = utcnow()
            outcome = self._run_task(task_id)
            if outcome == "cancelled":
                return {"stop": "cancelled"}
            if outcome == "authorization_invalid":
                return {"stop": "authorization invalid"}
        if phase == "recon" and state.get("rounds", 0) < 3:
            return {"phase": "assessment", "replan": True}
        return {"replan": False}

    def _after_dispatch(self, state: RunState) -> str:
        if state.get("stop"):
            return "finalize"
        return "plan" if state.get("replan") else "verify"

    def _run_task(self, task_id: uuid.UUID) -> str:
        with system_session() as db:
            task = db.get(AgentTask, task_id)
            a = db.get(Assessment, task.assessment_id)
            try:
                guard, scope_payload = load_assessment_guard(db, a)
                guard.check_active()
                asset = dict(guard.asset(str(task.asset_id)))
                if task.assessment_mode != guard.snapshot.assessment_mode or task.knowledge_mode != a.knowledge_mode:
                    raise ScopeViolation("task mode does not match the assessment's signed scope")
            except ScopeViolation as exc:
                task.status, task.finished_at = TaskStatus.blocked, utcnow()
                task.result_summary = {"error": exc.reason}
                return "authorization_invalid"
            budget = guard.snapshot.max_requests_total - a.request_count
            if budget <= 0:
                task.status, task.finished_at = TaskStatus.skipped, utcnow()
                task.result_summary = {"error": "assessment request budget exhausted"}
                return "budget"
            identities, secrets, problems = self._credentials(db, a, task, asset)
            params = dict(task.params)
            if task.requires_approval:
                appr = db.execute(select(Approval).where(Approval.agent_task_id == task.id,
                                                         Approval.status == ApprovalStatus.approved)).scalars().first()
                if appr is None:
                    task.status = TaskStatus.awaiting_approval
                    return "awaiting"
                params["approval_id"] = str(appr.id)
            scan = ScanRun(org_id=a.org_id, assessment_id=a.id, agent_task_id=task.id, tool_name=task.tool,
                           status="running", started_at=utcnow())
            db.add(scan)
            db.flush()
            scan_id = scan.id
            job = build_job(task_id=str(task.id), assessment_id=str(a.id), tool=task.tool, category_key=task.category,
                            mode=task.mode, asset=asset, target=task.target, params=params,
                            authorization=scope_payload, budget=budget, identities=identities,
                            knowledge_mode=task.knowledge_mode,
                            secrets=secrets)
            audit(db, org_id=a.org_id, actor_type="agent", actor_id=task.agent, action="task.dispatched",
                  resource_type="agent_task", resource_id=task.id,
                  details={"tool": task.tool, "category": task.category, "target": task.target,
                           "identities": [i["label"] for i in identities], "budget": budget,
                           "assessment_mode": task.assessment_mode, "knowledge_mode": task.knowledge_mode})
        try:
            result = self.job_runner(job)
        except JobRejected as exc:
            result = {"status": "blocked", "error": str(exc), "findings": [], "surface": [], "stats": {}}
        except Exception as exc:
            log.exception("scanner job failed")
            result = {"status": "failed", "error": f"{type(exc).__name__}", "findings": [], "surface": [],
                      "stats": {}}
        return self._process_result(task_id, scan_id, result, problems)

    def _credentials(self, db: Session, a: Assessment, task: AgentTask,
                     asset: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str], list[str]]:
        identities: list[dict[str, Any]] = []
        secrets: dict[str, str] = {}
        problems: list[str] = []
        if task.category in IDENTITY_CATEGORIES:
            for ident in db.execute(select(TestIdentity).where(
                    TestIdentity.project_id == a.project_id, TestIdentity.active.is_(True),
                    TestIdentity.id.in_([uuid.UUID(i) for i in a.identity_ids] or [uuid.uuid4()]))).scalars():
                if ident.auth_type == "none" or ident.credential_ref_id is None:
                    identities.append({"identity_id": str(ident.id), "label": ident.name, "auth_type": "none"})
                    continue
                try:
                    secret = release_secret(db, ident.credential_ref_id, a.org_id)
                except SecretUnavailable as exc:
                    problems.append(f"identity {ident.name}: {exc}")
                    continue
                identities.append({"identity_id": str(ident.id), "label": ident.name, "auth_type": ident.auth_type,
                                   "secret": secret, "header_name": ident.header_name})
        if task.category in ("db.config_audit", "cloud.config_audit"):
            row = db.get(Asset, uuid.UUID(asset["id"]))
            integ = db.get(Integration, row.integration_id) if row and row.integration_id else None
            if integ and integ.credential_ref_id and integ.org_id == a.org_id:
                try:
                    key = "dsn" if task.category == "db.config_audit" else "aws"
                    secrets[key] = release_secret(db, integ.credential_ref_id, a.org_id)
                except SecretUnavailable as exc:
                    problems.append(f"integration {integ.name}: {exc}")
        return identities, secrets, problems

    def _process_result(self, task_id: uuid.UUID, scan_id: uuid.UUID, result: dict[str, Any],
                        problems: list[str]) -> str:
        with system_session() as db:
            task = db.get(AgentTask, task_id)
            scan = db.get(ScanRun, scan_id)
            a = db.get(Assessment, task.assessment_id)
            status = result.get("status", "failed")
            stats = result.get("stats", {}) or {}
            scan.status = status
            scan.finished_at = utcnow()
            scan.tool_version = result.get("tool_version", "")[:60]
            scan.request_count = int(stats.get("budget_used", stats.get("requests", 0)) or 0)
            scan.error = result.get("error", "")[:5000]
            scan.stats = {k: v for k, v in stats.items() if k != "canary_results"}
            if result.get("raw_output"):
                key = f"org/{a.org_id}/assessments/{a.id}/raw/{scan.id}.out"
                get_store().put(key, base64.b64decode(result["raw_output"]))
                scan.raw_output_key = key
            a.request_count += scan.request_count
            assets = {str(x.id): x for x in db.execute(select(Asset).where(Asset.project_id == a.project_id)).scalars()}
            # Distinct findings: several observations of one site-wide weakness merge into a single finding.
            findings = list({f.id: f for f in ingest_result(db, assessment=a, scan_run=scan, result=result,
                                                            assets=assets)}.values())
            self._store_surface(db, a, task, result.get("surface", []))
            for cr in stats.get("canary_results", []) or []:
                canary = db.get(CanaryResource, uuid.UUID(cr["canary_id"]))
                if canary and canary.org_id == a.org_id:
                    canary.last_result = {**cr, "assessment_id": str(a.id), "at": utcnow().isoformat()}
                    canary.status = cr.get("status", canary.status)
                    if cr.get("cleaned_up"):
                        canary.cleaned_up_at = utcnow()
            task.status = {"succeeded": TaskStatus.succeeded, "partial": TaskStatus.succeeded,
                           "cancelled": TaskStatus.cancelled, "blocked": TaskStatus.blocked}.get(status,
                                                                                               TaskStatus.failed)
            task.finished_at = utcnow()
            task.result_summary = {
                "status": status, "findings": len(findings), "error": result.get("error", ""),
                "checks_passed": (result.get("checks_passed") or [])[:100],
                "checks_not_run": ((result.get("checks_not_run") or []) + problems)[:100],
                "notes": (result.get("notes") or [])[:50], "requests": scan.request_count,
                "partial": status == "partial",
            }
            audit(db, org_id=a.org_id, actor_type="agent", actor_id=task.agent, action="task.completed",
                  resource_type="agent_task", resource_id=task.id,
                  details={"status": status, "findings": len(findings), "requests": scan.request_count})
            return "cancelled" if status == "cancelled" else status

    def _store_surface(self, db: Session, a: Assessment, task: AgentTask, surface: list[dict[str, Any]]) -> None:
        now = utcnow()
        for s in surface[:2000]:
            loc = str(s.get("location", ""))[:1000]
            method = str(s.get("method", ""))[:10]
            existing = db.execute(select(AttackSurfaceItem).where(
                AttackSurfaceItem.asset_id == task.asset_id, AttackSurfaceItem.kind == s["kind"],
                AttackSurfaceItem.method == method, AttackSurfaceItem.location == loc)).scalar_one_or_none()
            if existing:
                existing.last_seen, existing.details, existing.assessment_id = now, s.get("details", {}), a.id
            else:
                db.add(AttackSurfaceItem(org_id=a.org_id, project_id=a.project_id, asset_id=task.asset_id,
                                         assessment_id=a.id, kind=s["kind"], method=method, location=loc,
                                         details=s.get("details", {}), first_seen=now, last_seen=now))
                db.flush()

    def verify(self, state: RunState) -> RunState:
        """Evidence Verification Agent: coverage matrix + retest reconciliation."""
        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(state["assessment_id"]))
            run = db.get(AgentRun, uuid.UUID(state["run_id"]))
            tasks = db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id)).scalars().all()
            coverage = coverage_matrix(a.categories, tasks)
            run.state = {**run.state, "coverage": coverage}
            if a.retest_of_id:
                self._reconcile_retest(db, a, tasks)
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="verification", action="evidence.verified",
                  resource_type="assessment", resource_id=a.id,
                  details={"categories": len(coverage), "tested": sum(1 for c in coverage if c["tested"])})
        return {}

    def _reconcile_retest(self, db: Session, a: Assessment, tasks: list[AgentTask]) -> None:
        ok = {(t.category, str(t.asset_id)) for t in tasks if t.status == TaskStatus.succeeded
              and not t.result_summary.get("partial")}
        prior = db.execute(select(Finding).where(Finding.project_id == a.project_id,
                                                 Finding.status.in_([FindingStatus.open, FindingStatus.in_remediation]),
                                                 Finding.category.in_(a.categories))).scalars().all()
        now = utcnow()
        for f in prior:
            if f.last_assessment_id == a.id:
                f.retest_result, f.retested_at = "still_vulnerable", now
                new_status = RemediationStatus.still_vulnerable
            elif (f.category, str(f.asset_id)) in ok:
                f.retest_result, f.retested_at, f.status = "fixed", now, FindingStatus.fixed
                f.history = [*f.history, {"at": now.isoformat(), "assessment": str(a.id), "event": "verified_fixed"}]
                new_status = RemediationStatus.verified_fixed
            else:
                f.retest_result = "not_retested"
                continue
            for rt in db.execute(select(RemediationTask).where(RemediationTask.finding_id == f.id)).scalars():
                if rt.status != RemediationStatus.wont_fix:
                    rt.status = new_status

    def analyze(self, state: RunState) -> RunState:
        """Attack Path Intelligence Agent + Risk Analysis Agent: evidence-based, no target interaction."""
        from redteam.analysis.attack_paths import build_attack_graph, prioritize_risk

        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(state["assessment_id"]))
            run = db.get(AgentRun, uuid.UUID(state["run_id"]))
            graph_ = build_attack_graph(db, a)
            risk = prioritize_risk(db, a, graph_)
            run.state = {**run.state, "attack_paths": graph_["summary"], "risk_analysis": risk}
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="attack_path", action="attack_paths.analyzed",
                  resource_type="assessment", resource_id=a.id, details=graph_["summary"])
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="risk", action="risk.prioritized",
                  resource_type="assessment", resource_id=a.id,
                  details={"verified_risk_score": risk["verified_risk_score"], "top": [r["title"] for r in
                                                                                      risk["priorities"][:5]]})
        return {}

    def remediate(self, state: RunState) -> RunState:
        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(state["assessment_id"]))
            findings = db.execute(select(Finding).where(
                Finding.last_assessment_id == a.id, Finding.status == FindingStatus.open,
                Finding.verification.in_([FindingVerification.validated, FindingVerification.confirmed]))).scalars()
            created = 0
            for f in findings:
                if f.severity.value == "info":
                    continue
                exists = db.execute(select(RemediationTask.id).where(RemediationTask.finding_id == f.id)).first()
                if exists:
                    continue
                ft = get_type(f.type_key)
                db.add(RemediationTask(org_id=a.org_id, finding_id=f.id, title=f"Fix: {f.title}"[:300],
                                       description=f.remediation, root_cause=ft.root_cause))
                created += 1
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="remediation", action="remediation.planned",
                  resource_type="assessment", resource_id=a.id, details={"tasks_created": created})
        return {}

    def finalize(self, state: RunState) -> RunState:
        with system_session() as db:
            a = db.get(Assessment, uuid.UUID(state["assessment_id"]))
            run = db.get(AgentRun, uuid.UUID(state["run_id"])) if state.get("run_id") else None
            pending = db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id,
                                                         AgentTask.status == TaskStatus.awaiting_approval)).scalars().all()
            stop = state.get("stop")
            if stop == "cancelled" or a.status == AssessmentStatus.cancelled:
                a.status = AssessmentStatus.cancelled
                for t in db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id,
                                                            AgentTask.status.notin_(TERMINAL))).scalars():
                    t.status = TaskStatus.cancelled
                a.completed_at = utcnow()
            elif stop:
                a.status, a.status_detail = AssessmentStatus.failed, stop
            elif pending:
                a.status = AssessmentStatus.awaiting_approval
                a.status_detail = f"{len(pending)} task(s) await human approval"
                db.add(Notification(org_id=a.org_id, kind="approval_required", title=f"Approval required: {a.name}",
                                    body=a.status_detail, link=f"/operations/{a.id}"))
            else:
                a.status = AssessmentStatus.completed
                a.completed_at = utcnow()
                a.status_detail = ""
                if run is not None:
                    run.state = {**run.state, "summary": self._summary(db, a, run)}
                db.add(Notification(org_id=a.org_id, kind="assessment_completed",
                                    title=f"Assessment completed: {a.name}", link=f"/operations/{a.id}"))
            if run is not None:
                run.status = a.status.value
                run.finished_at = utcnow() if a.status != AssessmentStatus.awaiting_approval else None
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="chief", action=f"assessment.{a.status.value}",
                  resource_type="assessment", resource_id=a.id, details={"detail": a.status_detail})
        return {}

    def _summary(self, db: Session, a: Assessment, run: AgentRun) -> dict[str, Any]:
        """The executive summary of record is deterministic and derived from verified results only. Model text is
        optional, vetted, and attached as a clearly labelled advisory narrative: it can never change a finding's
        verification status or stand in for evidence."""
        findings = db.execute(select(Finding).where(Finding.last_assessment_id == a.id)).scalars().all()
        stats = {"findings": len(findings), "requests": a.request_count}
        for f in findings:
            stats[f"severity_{f.severity.value}"] = stats.get(f"severity_{f.severity.value}", 0) + 1
            stats[f"verification_{f.verification.value}"] = stats.get(f"verification_{f.verification.value}", 0) + 1
        coverage = run.state.get("coverage", [])
        out: dict[str, Any] = {"source": "deterministic", "stats": stats,
                               **deterministic_summary(a.name, findings, coverage)}
        if self.llm.name == "none":
            return out
        narrative = self.llm.summarize(
            assessment_name=a.name, stats=stats,
            findings=[{"title": f.title, "severity": f.severity.value, "verification": f.verification.value,
                       "category": f.category} for f in findings],
            coverage=[{"category": c["category"], "status": c["status"]} for c in coverage])
        if narrative is None:
            return out
        problem = vet_model_text(" ".join([narrative.summary, *narrative.key_risks, *narrative.missing_evidence]),
                                 self._known_secrets(db, a))
        if problem:
            audit(db, org_id=a.org_id, actor_type="agent", actor_id="chief", action="llm.output_rejected",
                  resource_type="assessment", resource_id=a.id, details={"stage": "summary", "reason": problem})
            return out
        out["source"] = "deterministic+llm"
        out["ai_narrative"] = {"provider": self.llm.name, "summary": narrative.summary,
                               "key_risks": narrative.key_risks, "missing_evidence": narrative.missing_evidence,
                               "notice": "AI-generated narrative. Advisory only: the verified findings register "
                                         "and evidence are authoritative."}
        return out

    @staticmethod
    def _known_secrets(db: Session, a: Assessment) -> list[str]:
        """Secret values the platform holds for this project, used only to make sure model output never echoes
        one (the model is never given them, but target data could contain them)."""
        refs = [i.credential_ref_id for i in db.execute(select(TestIdentity).where(
            TestIdentity.project_id == a.project_id)).scalars() if i.credential_ref_id]
        refs += [i.credential_ref_id for i in db.execute(select(Integration).where(
            Integration.org_id == a.org_id)).scalars() if i.credential_ref_id]
        values = []
        for ref in refs:
            try:
                values.append(release_secret(db, ref, a.org_id))
            except SecretUnavailable:
                continue
        return values


def vet_model_text(text: str, secrets: list[str]) -> str:
    """Return a reason to reject model output, or '' when it may be shown to people."""
    for secret in secrets:
        for part in {secret, *secret.split(":")}:  # basic credentials are stored as user:password
            if len(part) >= 6 and part in text:
                return "model output contained a stored credential value"
    if redact_text(text) != text:
        return "model output contained credential-like material"
    return ""


def coverage_matrix(categories: list[str], tasks: list[AgentTask]) -> list[dict[str, Any]]:
    rows = []
    for cat in categories:
        ts = [t for t in tasks if t.category == cat]
        done = [t for t in ts if t.status == TaskStatus.succeeded]
        findings = sum(int(t.result_summary.get("findings", 0)) for t in done)
        if done and not any(t.result_summary.get("partial") for t in done):
            status = "tested_findings" if findings else "tested_passed"
        elif done:
            status = "partially_tested"
        else:
            status = "not_tested"
        reasons = sorted({r for t in ts if t.status != TaskStatus.succeeded
                          for r in ([t.result_summary.get("error")] if t.result_summary.get("error") else
                                    [*t.policy_decision.get("reasons", [])[:1], f"task {t.status.value}"])
                          if r})
        if not ts:
            reasons = ["no applicable assets, identities, canaries or integrations were configured"]
        rows.append({"category": cat, "label": CATEGORIES[cat].label if cat in CATEGORIES else cat, "status": status,
                     "tested": status in ("tested_findings", "tested_passed", "partially_tested"),
                     "tasks": len(ts), "succeeded": len(done), "findings": findings, "reasons": reasons[:5],
                     "checks_passed": sum(len(t.result_summary.get("checks_passed", [])) for t in done)})
    return rows


def deterministic_summary(name: str, findings: list[Finding], coverage: list[dict[str, Any]]) -> dict[str, Any]:
    confirmed = [f for f in findings if f.verification.value == "confirmed"]
    high = [f for f in findings if f.severity.value in ("high", "critical")]
    untested = [c["label"] for c in coverage if not c["tested"]]
    parts = [f"The assessment '{name}' produced {len(findings)} finding(s): {len(confirmed)} confirmed with "
             f"evidence and {len(high)} rated high or critical."]
    if confirmed:
        parts.append("Confirmed issues include: " + "; ".join(f.title for f in confirmed[:5]) + ".")
    if untested:
        parts.append("Areas not tested: " + ", ".join(untested) + ". Absence of findings there is not assurance.")
    return {"summary": " ".join(parts),
            "key_risks": [f"{f.title} ({f.severity.value}, {f.verification.value})"
                          for f in sorted(findings, key=lambda x: -x.risk_score)[:5]],
            "missing_evidence": [f"{c['label']}: {', '.join(c['reasons'][:2])}" for c in coverage if not c["tested"]][:8]}

