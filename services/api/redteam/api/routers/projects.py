"""Projects, assets, ownership verification, scope policies, authorizations, identities, integrations, canaries."""
from __future__ import annotations

import secrets
import uuid
from datetime import UTC

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.api.deps import OrgContext, client_ip, get_db, get_or_404, require
from redteam.api.schemas import (
    AssetIn,
    AssetOut,
    AuthorizationIn,
    AuthorizationOut,
    CanaryIn,
    CanaryOut,
    IdentityIn,
    IdentityOut,
    IntegrationIn,
    IntegrationOut,
    ProjectIn,
    ProjectOut,
    ScopePolicyIn,
    ScopePolicyOut,
    VerificationIn,
    VerificationOut,
)
from redteam.audit.log import record as audit
from redteam.db.base import utcnow
from redteam.db.models import (
    Asset,
    AssetType,
    Authorization,
    CanaryResource,
    CredentialReference,
    Criticality,
    DomainVerification,
    Environment,
    Integration,
    Project,
    ScopePolicy,
    TestIdentity,
    VerificationMethod,
    VerificationStatus,
)
from redteam.scope.guard import ScopeViolation
from redteam.security.vault import revoke_secret, store_secret
from redteam.services.authorization import AuthorizationError, create_authorization, verify_record
from redteam.services.verification import check_verification, instructions, start_verification

router = APIRouter(prefix="/api/v1/orgs/{org_id}", tags=["projects"])


def _audit(db: Session, ctx: OrgContext, request: Request, action: str, rtype: str, rid, details=None) -> None:
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action=action, resource_type=rtype,
          resource_id=rid, ip=client_ip(request), details=details or {})


# ---------------------------------------------------------------- projects
@router.get("/projects", response_model=list[ProjectOut])
def list_projects(ctx: OrgContext = Depends(require("project:read")), db: Session = Depends(get_db)):
    return db.execute(select(Project).where(Project.org_id == ctx.org_id).order_by(Project.created_at)).scalars().all()


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectIn, request: Request, ctx: OrgContext = Depends(require("project:write")),
                   db: Session = Depends(get_db)):
    p = Project(org_id=ctx.org_id, name=body.name, description=body.description,
                environment=Environment(body.environment), created_by=ctx.user_id)
    db.add(p)
    db.flush()
    _audit(db, ctx, request, "project.created", "project", p.id, {"name": p.name})
    return p
