"""Authentication, session security, RBAC and tenant isolation (API layer and PostgreSQL RLS)."""
from __future__ import annotations

import uuid

import pyotp
import pytest
from conftest import Api
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

PASSWORD = "Sup3r-Secret-Pass!"


def test_password_policy_rejects_weak_and_email_derived_passwords(api) -> None:
    for weak in ("short", "passwordpassword", "owner@acme-security.com1A!"):
        r = api.post("/api/v1/auth/register", {"email": "owner@acme-security.com", "password": weak,
                                                "full_name": "T", "organization_name": "Acme"})
        assert r.status_code == 422, (weak, r.text)


def test_session_cookie_flags_and_no_secret_in_body(api) -> None:
    r = api.post("/api/v1/auth/register", {"email": "owner@acme-security.com", "password": PASSWORD,
                                            "full_name": "T", "organization_name": "Acme"})
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("rt_session="))
    assert "HttpOnly" in session and "SameSite=lax" in session.replace("samesite", "SameSite")
    csrf = next(c for c in cookies if c.startswith("rt_csrf="))
    assert "HttpOnly" not in csrf  # readable by the SPA so it can echo it in the header
    assert PASSWORD not in r.text and "password_hash" not in r.text


def test_duplicate_registration_and_unauthenticated_access(api, app) -> None:
    api.register("owner@acme-security.com")
    r = api.post("/api/v1/auth/register", {"email": "OWNER@acme-security.com", "password": PASSWORD,
                                            "full_name": "T", "organization_name": "Other"})
    assert r.status_code == 409
    anon = Api(app)
    assert anon.get("/api/v1/auth/me").status_code == 401
    assert anon.get(f"/api/v1/orgs/{api.org_id}/projects").status_code == 401


def test_login_lockout_after_repeated_failures(api, app) -> None:
    api.register("owner@acme-security.com")
    other = Api(app)
    for _ in range(5):
        assert other.post("/api/v1/auth/login", {"email": "owner@acme-security.com", "password": "wrong-Pass-123!"}
                          ).status_code == 401
    # Locked: even the right password is refused, with the same generic message (no account enumeration).
    r = other.post("/api/v1/auth/login", {"email": "owner@acme-security.com", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "invalid credentials"
    unknown = other.post("/api/v1/auth/login", {"email": "nobody@acme-security.com", "password": PASSWORD})
    assert unknown.status_code == 401 and unknown.json()["detail"] == "invalid credentials"
