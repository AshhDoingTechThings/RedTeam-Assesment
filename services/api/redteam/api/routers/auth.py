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


@router.post("/register", response_model=MeOut, status_code=201)
def register(body: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)) -> MeOut:
    if not limiter.hit(f"register:{client_ip(request)}", 10, 3600):
        raise HTTPException(429, "too many registrations from this address")
    problems = password_problems(body.password, body.email)
    if problems:
        raise HTTPException(422, "password " + "; ".join(problems))
    email = body.email.lower()
    if db.execute(select(User.id).where(func.lower(User.email) == email)).first():
        raise HTTPException(409, "an account with this email already exists")
    user = User(email=email, full_name=body.full_name.strip(), password_hash=hash_password(body.password))
    org = Organization(name=body.organization_name.strip(), slug=_slug(body.organization_name))
    db.add_all([user, org])
    db.flush()
    db.add(Membership(org_id=org.id, user_id=user.id, role_id=get_role(db, "owner").id))
    set_tenant_context(db, org.id)
    audit(db, org_id=org.id, actor_type="user", actor_id=user.id, action="org.created", resource_type="organization",
          resource_id=org.id, ip=client_ip(request), details={"name": org.name})
    _set_session(db, response, user, request, mfa_verified=True)
    db.flush()
    return _me(db, user)


@router.post("/login", response_model=MeOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> MeOut:
    ip = client_ip(request)
    email = body.email.lower()
    if not limiter.hit(f"login-ip:{ip}", 30, 300) or not limiter.hit(f"login-email:{email}", 10, 300):
        raise HTTPException(429, "too many login attempts; try again later")
    user = db.execute(select(User).where(func.lower(User.email) == email)).scalar_one_or_none()
    s = get_settings()
    now = utcnow()
    if user is not None and user.locked_until is not None:
        locked = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=now.tzinfo)
        if locked > now:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    ok = verify_password(body.password, user.password_hash if user else None)
    if not ok or user is None or not user.is_active:
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= s.login_max_failures:
                user.locked_until = now + timedelta(minutes=s.login_lockout_minutes)
                user.failed_logins = 0
            audit(db, org_id=None, actor_type="user", actor_id=user.id, action="auth.login_failed", ip=ip)
            # Persist the counter/lockout and audit entry: the request session rolls back on HTTPException.
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    user.failed_logins = 0
    user.last_login_at = now
    _set_session(db, response, user, request, mfa_verified=not user.mfa_enabled)
    audit(db, org_id=None, actor_type="user", actor_id=user.id, action="auth.login", ip=ip,
          details={"mfa_pending": user.mfa_enabled})
    db.flush()
    return _me(db, user, mfa_pending=user.mfa_enabled)


@router.post("/mfa/verify", response_model=MeOut)
def mfa_verify(body: MfaCodeIn, request: Request, response: Response, p: Principal = Depends(principal_pre_mfa),
               db: Session = Depends(get_db)) -> MeOut:
    if not limiter.hit(f"mfa:{p.user.id}", 10, 300):
        raise HTTPException(429, "too many attempts")
    if not p.user.mfa_enabled or not p.user.mfa_secret_enc:
        raise HTTPException(400, "MFA not enabled")
    secret = decrypt(p.user.mfa_secret_enc, purpose=MFA_PURPOSE, aad=str(p.user.id).encode()).decode()
    if not verify_totp(secret, body.code):
        raise HTTPException(401, "invalid code")
    p.session.revoked_at = utcnow()  # rotate the session on privilege change (session fixation defence)
    _set_session(db, response, p.user, request, mfa_verified=True)
    db.flush()
    return _me(db, p.user)


@router.post("/logout", status_code=204)
def logout(response: Response, p: Principal = Depends(principal_pre_mfa)) -> Response:
    p.session.revoked_at = utcnow()
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    response.status_code = 204
    return response


@router.get("/me", response_model=MeOut)
def me(p: Principal = Depends(principal), db: Session = Depends(get_db)) -> MeOut:
    return _me(db, p.user)


@router.post("/mfa/setup")
def mfa_setup(p: Principal = Depends(principal), db: Session = Depends(get_db)) -> dict[str, str]:
    if p.user.mfa_enabled:
        raise HTTPException(400, "MFA already enabled")
    secret = new_totp_secret()
    p.user.mfa_secret_enc = encrypt(secret.encode(), purpose=MFA_PURPOSE, aad=str(p.user.id).encode())
    return {"secret": secret, "otpauth_uri": totp_uri(secret, p.user.email, get_settings().app_name)}


@router.post("/mfa/enable", response_model=UserOut)
def mfa_enable(body: MfaCodeIn, request: Request, p: Principal = Depends(principal),
               db: Session = Depends(get_db)) -> UserOut:
    if not p.user.mfa_secret_enc:
        raise HTTPException(400, "call /mfa/setup first")
    secret = decrypt(p.user.mfa_secret_enc, purpose=MFA_PURPOSE, aad=str(p.user.id).encode()).decode()
    if not verify_totp(secret, body.code):
        raise HTTPException(401, "invalid code")
    p.user.mfa_enabled = True
    p.session.mfa_verified = True
    audit(db, org_id=None, actor_type="user", actor_id=p.user.id, action="auth.mfa_enabled", ip=client_ip(request))
    return UserOut.model_validate(p.user)


# ---------------------------------------------------------------- organizations
@orgs_router.get("/{org_id}/members")
def members(ctx: OrgContext = Depends(require("org:read")), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.execute(select(Membership).where(Membership.org_id == ctx.org_id)).scalars().all()
    out = []
    for m in rows:
        u = db.get(User, m.user_id)
        out.append({"user_id": str(u.id), "email": u.email, "full_name": u.full_name, "role": m.role.name,
                    "mfa_enabled": u.mfa_enabled})
    return out


@orgs_router.post("/{org_id}/members", status_code=201)
def add_member(body: MemberIn, request: Request, ctx: OrgContext = Depends(require("org:manage")),
               db: Session = Depends(get_db)) -> dict:
    user = db.execute(select(User).where(func.lower(User.email) == body.email.lower())).scalar_one_or_none()
    if user is None:
        raise HTTPException(404, "user must register before being added")
    m = db.execute(select(Membership).where(Membership.org_id == ctx.org_id, Membership.user_id == user.id)
                   ).scalar_one_or_none()
    role = get_role(db, body.role)
    if m is None:
        db.add(Membership(org_id=ctx.org_id, user_id=user.id, role_id=role.id))
    else:
        m.role_id = role.id
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="member.role_set",
          resource_type="user", resource_id=user.id, ip=client_ip(request), details={"role": body.role})
    return {"user_id": str(user.id), "role": body.role}
