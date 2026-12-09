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


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, ctx: OrgContext = Depends(require("project:read")),
                db: Session = Depends(get_db)):
    return get_or_404(db, Project, project_id, ctx.org_id)


# ---------------------------------------------------------------- assets
@router.get("/assets", response_model=list[AssetOut])
def list_assets(project_id: uuid.UUID | None = None, ctx: OrgContext = Depends(require("asset:read")),
                db: Session = Depends(get_db)):
    q = select(Asset).where(Asset.org_id == ctx.org_id)
    if project_id:
        q = q.where(Asset.project_id == project_id)
    return db.execute(q.order_by(Asset.created_at)).scalars().all()


@router.post("/projects/{project_id}/assets", response_model=AssetOut, status_code=201)
def create_asset(project_id: uuid.UUID, body: AssetIn, request: Request,
                 ctx: OrgContext = Depends(require("asset:write")), db: Session = Depends(get_db)):
    get_or_404(db, Project, project_id, ctx.org_id)
    try:
        body.validate_identifier()
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if body.integration_id:
        get_or_404(db, Integration, body.integration_id, ctx.org_id)
    if db.execute(select(Asset.id).where(Asset.project_id == project_id,
                                         Asset.identifier == body.identifier)).first():
        raise HTTPException(409, "asset already registered in this project")
    a = Asset(org_id=ctx.org_id, project_id=project_id, asset_type=AssetType(body.asset_type), name=body.name,
              identifier=body.identifier.rstrip("/") if body.asset_type in ("web_application", "api")
              else body.identifier, criticality=Criticality(body.criticality),
              integration_id=body.integration_id, attributes=body.attributes)
    db.add(a)
    db.flush()
    _audit(db, ctx, request, "asset.registered", "asset", a.id, {"identifier": a.identifier})
    return a


@router.patch("/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: uuid.UUID, body: AssetIn, request: Request,
                 ctx: OrgContext = Depends(require("asset:write")), db: Session = Depends(get_db)):
    a = get_or_404(db, Asset, asset_id, ctx.org_id)
    if body.identifier.rstrip("/") != a.identifier.rstrip("/") or body.asset_type != a.asset_type.value:
        raise HTTPException(422, "identifier and type cannot change; register a new asset (re-verification needed)")
    if body.integration_id:
        get_or_404(db, Integration, body.integration_id, ctx.org_id)
    a.name, a.criticality, a.attributes, a.integration_id = (body.name, Criticality(body.criticality),
                                                             body.attributes, body.integration_id)
    _audit(db, ctx, request, "asset.updated", "asset", a.id)
    return a


# ---------------------------------------------------------------- ownership verification
def _vout(v: DomainVerification, a: Asset) -> VerificationOut:
    out = VerificationOut.model_validate(v)
    out.instructions = instructions(v, a)
    return out


@router.get("/assets/{asset_id}/verifications", response_model=list[VerificationOut])
def list_verifications(asset_id: uuid.UUID, ctx: OrgContext = Depends(require("asset:read")),
                       db: Session = Depends(get_db)):
    a = get_or_404(db, Asset, asset_id, ctx.org_id)
    rows = db.execute(select(DomainVerification).where(DomainVerification.asset_id == a.id)
                      .order_by(DomainVerification.created_at.desc())).scalars().all()
    return [_vout(v, a) for v in rows]
