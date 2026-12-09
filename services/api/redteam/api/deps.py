"""Request dependencies: DB session with tenant context, session authentication, CSRF and RBAC."""
from __future__ import annotations

import ipaddress
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.config import get_settings
from redteam.db.base import session_factory, set_tenant_context, utcnow
from redteam.db.models import Membership, User, UserSession
from redteam.security.crypto import hash_token
from redteam.security.rbac import role_permissions

SESSION_COOKIE = "rt_session"
CSRF_COOKIE = "rt_csrf"
CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def get_db() -> Iterator[Session]:
    db = session_factory()()
    db.info["rt_tenant"] = ("", False)  # deny-all RLS context until an organization is resolved
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _trusted(ip: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def client_ip(request: Request) -> str:
    """Client address for rate limiting and audit. X-Forwarded-For is honoured only when the TCP peer is a configured
    trusted proxy, and then the right-most address that is not itself a trusted proxy is used (left-most entries
    are client-controlled and spoofable)."""
    peer = request.client.host if request.client else ""
    nets = [ipaddress.ip_network(c, strict=False) for c in get_settings().trusted_proxy_cidrs]
    if not nets or not _trusted(peer, nets):
        return peer
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        if not _trusted(hop, nets):
            return hop[:64]
    return peer


@dataclass
class Principal:
    user: User
    session: UserSession


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def current_session(request: Request, db: Session = Depends(get_db), *, require_mfa: bool = True) -> Principal:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "authentication required")
    sess = db.execute(select(UserSession).where(UserSession.token_hash == hash_token(token))).scalar_one_or_none()
    now = utcnow()
    settings = get_settings()
    if (sess is None or sess.revoked_at is not None or _aware(sess.expires_at) <= now
            or _aware(sess.last_seen_at) + timedelta(minutes=settings.session_idle_minutes) <= now):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired")
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "account disabled")
    if require_mfa and user.mfa_enabled and not sess.mfa_verified:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "mfa required")
    if request.method not in SAFE_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        cookie = request.cookies.get(CSRF_COOKIE, "")
        if not header or header != cookie or hash_token(header) != sess.csrf_hash:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")
    if (now - _aware(sess.last_seen_at)).total_seconds() > 60:
        sess.last_seen_at = now
    return Principal(user=user, session=sess)


def principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    return current_session(request, db)


def principal_pre_mfa(request: Request, db: Session = Depends(get_db)) -> Principal:
    return current_session(request, db, require_mfa=False)
