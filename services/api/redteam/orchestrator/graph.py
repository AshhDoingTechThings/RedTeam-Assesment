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


def authorization_payload(auth: Authorization) -> dict[str, Any]:
    return {"scope_snapshot": auth.scope_snapshot, "statement": auth.statement,
            "responsible": str(auth.responsible_user_id), "signature": auth.signature,
            "revoked": auth.revoked_at is not None}


def load_guard(auth: Authorization) -> ScopeGuard:
    p = authorization_payload(auth)
    return guard_from_record(p["scope_snapshot"], p["statement"], p["responsible"], p["signature"],
                             revoked=p["revoked"])
