"""Findings, evidence, attack surface, attack-path graph, remediation and reports."""
from __future__ import annotations

import uuid
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.api.deps import OrgContext, client_ip, get_db, get_or_404, require
from redteam.api.schemas import (
    EvidenceOut,
    FindingOut,
    FindingUpdateIn,
    RemediationOut,
    RemediationUpdateIn,
    ReportIn,
    ReportOut,
)
from redteam.audit.log import record as audit
from redteam.db.base import utcnow
from redteam.db.models import (
    Assessment,
    Asset,
    AttackSurfaceItem,
    Evidence,
    Finding,
    FindingStatus,
    RemediationStatus,
    RemediationTask,
    Report,
)
from redteam.reporting.builder import build_report
from redteam.reporting.render import RENDERERS
from redteam.storage.objects import get_store

router = APIRouter(prefix="/api/v1/orgs/{org_id}", tags=["findings"])


@router.get("/findings", response_model=list[FindingOut])
def list_findings(project_id: uuid.UUID | None = None, assessment_id: uuid.UUID | None = None,
                  category: str | None = None, category_prefix: str | None = None, severity: str | None = None,
                  verification: str | None = None, status: str | None = None,
                  ctx: OrgContext = Depends(require("finding:read")), db: Session = Depends(get_db)):
    q = select(Finding).where(Finding.org_id == ctx.org_id)
    if project_id:
        q = q.where(Finding.project_id == project_id)
    if assessment_id:
        q = q.where(Finding.last_assessment_id == assessment_id)
    if category:
        q = q.where(Finding.category == category)
    if category_prefix:
        q = q.where(Finding.category.startswith(category_prefix))
    if severity:
        q = q.where(Finding.severity == severity)
    if verification:
        q = q.where(Finding.verification == verification)
    if status:
        q = q.where(Finding.status == status)
    return db.execute(q.order_by(Finding.risk_score.desc(), Finding.last_seen.desc()).limit(1000)).scalars().all()
