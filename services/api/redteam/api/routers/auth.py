"""Authentication: registration, password login with lockout, TOTP MFA, session cookies, logout."""
from __future__ import annotations

import re
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redteam.api.deps import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    OrgContext,
    Principal,
    client_ip,
    get_db,
    limiter,
    principal,
    principal_pre_mfa,
    require,
)
from redteam.api.schemas import LoginIn, MemberIn, MembershipOut, MeOut, MfaCodeIn, RegisterIn, UserOut
from redteam.audit.log import record as audit
from redteam.config import get_settings
from redteam.db.base import set_tenant_context, utcnow
from redteam.db.models import Membership, Organization, User, UserSession
from redteam.security.crypto import decrypt, encrypt, hash_token, token_urlsafe
from redteam.security.passwords import (
    hash_password,
    new_totp_secret,
    password_problems,
    totp_uri,
    verify_password,
    verify_totp,
)
from redteam.security.rbac import role_permissions
from redteam.services.seed import get_role

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
orgs_router = APIRouter(prefix="/api/v1/orgs", tags=["organizations"])
MFA_PURPOSE = "mfa-secret"


def _set_session(db: Session, response: Response, user: User, request: Request, *, mfa_verified: bool) -> None:
    s = get_settings()
    token, csrf = token_urlsafe(32), token_urlsafe(24)
    db.add(UserSession(user_id=user.id, token_hash=hash_token(token), csrf_hash=hash_token(csrf),
                       mfa_verified=mfa_verified, expires_at=utcnow() + timedelta(minutes=s.session_ttl_minutes),
                       ip=client_ip(request), user_agent=request.headers.get("user-agent", "")[:300]))
    max_age = s.session_ttl_minutes * 60
    response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=s.cookie_secure, samesite="lax",
                        max_age=max_age, path="/")
    response.set_cookie(CSRF_COOKIE, csrf, httponly=False, secure=s.cookie_secure, samesite="lax",
                        max_age=max_age, path="/")


def _me(db: Session, user: User, mfa_pending: bool = False) -> MeOut:
    rows = db.execute(select(Membership).where(Membership.user_id == user.id)).scalars().all()
    return MeOut(user=UserOut.model_validate(user), mfa_pending=mfa_pending,
                 memberships=[MembershipOut(org_id=m.org_id, org_name=m.organization.name, role=m.role.name,
                                            permissions=sorted(role_permissions(m.role.name))) for m in rows])


def _slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"
