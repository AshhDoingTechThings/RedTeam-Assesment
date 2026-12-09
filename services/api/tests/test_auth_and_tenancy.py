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


def test_csrf_required_for_state_changes(api) -> None:
    api.register("owner@acme-security.com")
    url = f"/api/v1/orgs/{api.org_id}/projects"
    assert api.c.post(url, json={"name": "x"}).status_code == 403  # no header
    assert api.c.post(url, json={"name": "x"}, headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert api.post(url, {"name": "x"}).status_code == 201
    assert api.c.get(url).status_code == 200  # safe methods need no token


def test_logout_revokes_server_side_session(api) -> None:
    api.register("owner@acme-security.com")
    token, csrf = api.c.cookies.get("rt_session"), api.c.cookies.get("rt_csrf")
    assert api.post("/api/v1/auth/logout").status_code == 204
    api.c.cookies.set("rt_session", token)
    api.c.cookies.set("rt_csrf", csrf)
    r = api.get("/api/v1/auth/me")
    assert r.status_code == 401 and r.json()["detail"] == "session expired"


def test_mfa_enrolment_login_and_session_rotation(api, app) -> None:
    api.register("owner@acme-security.com")
    setup = api.post("/api/v1/auth/mfa/setup").json()
    totp = pyotp.TOTP(setup["secret"])
    assert api.post("/api/v1/auth/mfa/enable", {"code": "000000" if totp.now() != "000000" else "111111"}
                    ).status_code == 401
    assert api.post("/api/v1/auth/mfa/enable", {"code": totp.now()}).status_code == 200

    c = Api(app)
    r = c.post("/api/v1/auth/login", {"email": "owner@acme-security.com", "password": PASSWORD})
    assert r.status_code == 200 and r.json()["mfa_pending"] is True
    assert c.get("/api/v1/auth/me").status_code == 401  # password alone is not enough
    assert c.get(f"/api/v1/orgs/{api.org_id}/projects").status_code == 401
    pre_mfa_token = c.c.cookies.get("rt_session")
    assert c.post("/api/v1/auth/mfa/verify", {"code": "123456" if totp.now() != "123456" else "654321"}
                  ).status_code == 401
    assert c.post("/api/v1/auth/mfa/verify", {"code": totp.now()}).status_code == 200
    assert c.get("/api/v1/auth/me").status_code == 200
    assert c.c.cookies.get("rt_session") != pre_mfa_token  # rotated: the pre-MFA session is dead
    stale = Api(app)
    stale.c.cookies.set("rt_session", pre_mfa_token)
    assert stale.get("/api/v1/auth/me").status_code == 401


def _member(api: Api, app, email: str, role: str) -> Api:
    m = Api(app)
    m.register(email, org=f"{email} personal org")
    r = api.post(f"/api/v1/orgs/{api.org_id}/members", {"email": email, "role": role})
    assert r.status_code == 201, r.text
    m.org_id = api.org_id
    return m


def test_viewer_is_read_only_and_cannot_read_evidence_or_audit(api, app) -> None:
    api.register("owner@acme-security.com")
    pid = api.post("/api/v1/orgs/{org}/projects", {"name": "Web"}).json()["id"]
    viewer = _member(api, app, "viewer@acme-security.com", "viewer")
    assert viewer.get("/api/v1/orgs/{org}/projects").status_code == 200
    assert viewer.get("/api/v1/orgs/{org}/findings").status_code == 200
    assert viewer.post("/api/v1/orgs/{org}/projects", {"name": "nope"}).status_code == 403
    assert viewer.post(f"/api/v1/orgs/{{org}}/projects/{pid}/assets", {
        "asset_type": "web_application", "name": "x", "identifier": "https://app.acme-security.com"}
    ).status_code == 403
    assert viewer.get("/api/v1/orgs/{org}/evidence").status_code == 403
    assert viewer.get("/api/v1/orgs/{org}/audit-logs").status_code == 403
    assert viewer.post("/api/v1/orgs/{org}/members", {"email": "viewer@acme-security.com", "role": "owner"}
                       ).status_code == 403  # no self-promotion


def test_analyst_cannot_authorize_scope_or_approve(api, app) -> None:
    api.register("owner@acme-security.com")
    pid = api.post("/api/v1/orgs/{org}/projects", {"name": "Web"}).json()["id"]
    analyst = _member(api, app, "analyst@acme-security.com", "analyst")
    assert analyst.post("/api/v1/orgs/{org}/projects", {"name": "ok"}).status_code == 201
    assert analyst.post(f"/api/v1/orgs/{{org}}/projects/{pid}/scope-policies", {
        "name": "s", "asset_ids": [], "allowed_categories": ["web.headers"]}).status_code == 403
    assert analyst.post(f"/api/v1/orgs/{{org}}/projects/{pid}/identities", {
        "name": "x", "auth_type": "bearer", "secret": "s3cret"}).status_code == 403
    assert analyst.post("/api/v1/orgs/{org}/integrations", {
        "kind": "private_network", "name": "n", "config": {"cidrs": ["10.0.0.0/8"]}}).status_code == 403


def test_cross_tenant_access_returns_404_everywhere(api, app) -> None:
    api.register("owner@acme-security.com")
    pid = api.post("/api/v1/orgs/{org}/projects", {"name": "Secret project"}).json()["id"]
    org_a = api.org_id
    intruder = Api(app)
    intruder.register("intruder@other-corp.com", org="Other Corp")
    # Direct access to the other organization: indistinguishable from a non-existent one.
    for path in ("projects", "findings", "evidence", "assessments", "audit-logs", "members"):
        r = intruder.get(f"/api/v1/orgs/{org_a}/{path}")
        assert r.status_code == 404, (path, r.status_code)
    assert intruder.get(f"/api/v1/orgs/{uuid.uuid4()}/projects").json() == r.json()
    # Object id of tenant A through tenant B's own organization path.
    assert intruder.get(f"/api/v1/orgs/{{org}}/projects/{pid}").status_code == 404
    assert intruder.post(f"/api/v1/orgs/{{org}}/projects/{pid}/assets", {
        "asset_type": "web_application", "name": "x", "identifier": "https://x.other-corp.com"}).status_code == 404
    assert pid not in intruder.get("/api/v1/orgs/{org}/projects").text


def test_row_level_security_enforced_in_database(api, app, is_postgres) -> None:
    if not is_postgres:
        pytest.skip("RLS is a PostgreSQL feature")
    from redteam.db.base import session_factory, set_tenant_context
    from redteam.db.models import AuditLog, Project

    api.register("owner@acme-security.com")
    pid = uuid.UUID(api.post("/api/v1/orgs/{org}/projects", {"name": "A"}).json()["id"])
    org_a = uuid.UUID(api.org_id)
    other = Api(app)
    other.register("b@other-corp.com", org="Bravo Corp")
    org_b = uuid.UUID(other.org_id)

    s = session_factory()()
    try:
        set_tenant_context(s, org_b)
        # Even an unfiltered query (a service-layer bug) cannot see tenant A's rows.
        assert pid not in {p.id for p in s.execute(select(Project)).scalars()}
        assert s.get(Project, pid) is None
        assert all(r.org_id in (org_b, None) for r in s.execute(select(AuditLog)).scalars())
        s.add(Project(org_id=org_a, name="planted by B"))
        with pytest.raises(DBAPIError):
            s.flush()
        s.rollback()
        set_tenant_context(s, None)  # no tenant context at all: nothing is visible
        assert s.execute(select(Project)).scalars().all() == []
    finally:
        s.close()


def test_audit_log_is_append_only(api, db, is_postgres) -> None:
    if not is_postgres:
        pytest.skip("trigger-enforced on PostgreSQL")
    from sqlalchemy import text

    api.register("owner@acme-security.com")
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE audit_logs SET action = 'tampered'"))
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM audit_logs"))
    db.rollback()
