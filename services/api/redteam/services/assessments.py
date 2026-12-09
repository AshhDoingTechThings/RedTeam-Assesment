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
