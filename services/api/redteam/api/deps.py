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
