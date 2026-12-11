"""Dual operating mode: External Black Box vs Authorized Full Red Team.

Every requirement is exercised through the real enforcement points (API, policy engine, orchestrator, signed
scanner jobs, scanner re-checks, PostgreSQL constraints/triggers) against the local intentionally vulnerable lab.
No public website or public data source is contacted: certificate-transparency/OSV lookups are disabled and the
intel HTTP transport is a tripwire that fails the test if anything tries to use it."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import text
from test_prompt_injection import CompromisedProvider
from test_vertical_slice import setup_target

from redteam.config import get_settings
from redteam.db.base import system_session
from redteam.db.models import Assessment, Asset, Membership
from redteam.integrations.native import public_intel
from redteam.integrations.registry import get_registry
from redteam.orchestrator import graph
from redteam.orchestrator.llm import LLMGateway
from redteam.policy.engine import TaskProposal, evaluate
from redteam.policy.modes import BLACK_BOX_CATEGORIES, BLACK_BOX_TOOLS
from redteam.scope import guard as guard_module
from redteam.scope.context import assessment_payload, guard_for_payload, load_assessment_guard
from redteam.scope.guard import ScopeViolation, guard_from_record
from redteam.security import signing
from redteam.security.crypto import canonical_json
from redteam.workers.jobs import JobRejected, build_job, execute_job

BB = "external_black_box"
FULL = "authorized_full"
# Locations a Black Box run must never request, by any method.
NEVER_REQUESTED = ("/backup/db.sql", "/.env", "/.git", "/downloads/notes-backup.zip", "/internal", "/admin",
                   "/api/admin", "/__lab")
FULL_ONLY_CATEGORIES = ["web.exposure", "web.dast_active", "web.dast_passive", "auth.session", "authz.access_control",
                        "data.exposure", "api.security", "auth.session_invalidation", "web.cors"]


@pytest.fixture(autouse=True)
def _black_box_lab(monkeypatch):
    """The lab listens on 127.0.0.1: allowed for Black Box only through the development/test lab setting."""
    s = get_settings()
    monkeypatch.setattr(s, "black_box_lab_cidrs", ["127.0.0.1/32"])
    monkeypatch.setattr(s, "public_intel_external_lookups", False)

    def tripwire(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"public data source contacted during a test: {request.url}")

    monkeypatch.setattr(public_intel, "INTEL_TRANSPORT", httpx.MockTransport(tripwire))


def bb_asset(api, lab, *, register: bool = True, project: str | None = None) -> dict:
    if register:
        api.register("analyst@acme-security.com")
    pid = project or api.post("/api/v1/orgs/{org}/projects", {"name": "External", "environment": "production"}).json()["id"]
    asset = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/assets", {
        "asset_type": "web_application", "name": "Public site", "identifier": lab.url, "criticality": "medium"})
    assert asset.status_code in (201, 409), asset.text
    if asset.status_code == 409:
        asset_id = next(a["id"] for a in api.get(f"/api/v1/orgs/{{org}}/assets?project_id={pid}").json()
                        if a["identifier"] == lab.url)
    else:
        asset_id = asset.json()["id"]
    return {"project": pid, "asset": asset_id}


def launch_bb(api, asset_id: str, **extra) -> httpx.Response:
    body = {"assessment_mode": BB, "asset_id": asset_id, "name": "Public surface", "acknowledge": True, **extra}
    return api.post("/api/v1/orgs/{org}/assessments", body)


def assert_nothing_sensitive_requested(lab) -> None:
    for req in lab.requests:
        method, path = req.split(" ", 1)
        assert method in ("GET", "HEAD"), f"Black Box sent a non-read request: {req}"
        for p in NEVER_REQUESTED:
            assert not path.startswith(p), f"Black Box requested a sensitive location: {req}"


def black_box_assessment(db, lab, org_id: str) -> Assessment:
    from redteam.services.assessments import create_black_box_assessment

    asset = db.query(Asset).filter(Asset.identifier == lab.url, Asset.org_id == uuid.UUID(org_id)).first()
    user_id = db.query(Membership.user_id).filter(Membership.org_id == asset.org_id).first()[0]
    return create_black_box_assessment(db, asset=asset, name="direct", objective="", categories=[],
                                       user_id=user_id, acknowledged=True)


# --------------------------------------------------------------------------------------------- 1
def test_1_black_box_runs_without_ownership_verification(api, lab) -> None:
    t = bb_asset(api, lab)
    asset = next(x for x in api.get(f"/api/v1/orgs/{{org}}/assets?project_id={t['project']}").json() if x["id"] == t["asset"])
    assert asset["verification_status"] == "unverified"
    # No authorization record, no scope policy, no verification: only the acknowledgement is required.
    assert launch_bb(api, t["asset"], acknowledge=False).status_code == 422
    r = launch_bb(api, t["asset"])
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["assessment_mode"] == BB and a["authorization_id"] is None and a["target_host"] == "127.0.0.1"
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{a['id']}").json()
    assert detail["assessment"]["status"] == "completed", detail["assessment"]
    tasks = detail["tasks"]
    assert tasks and all(x["assessment_mode"] == BB for x in tasks)
    assert {x["tool"] for x in tasks} <= BLACK_BOX_TOOLS
    assert {x["category"] for x in tasks} <= BLACK_BOX_CATEGORIES
    assert {x["status"] for x in tasks} <= {"succeeded", "skipped"}, [(x["category"], x["status"],
                                                                       x["result_summary"]) for x in tasks]
    assert detail["assessment"]["request_count"] <= 300
    assert_nothing_sensitive_requested(lab)
    assert "GET /robots.txt" in lab.requests  # robots.txt consulted (and honoured)

    findings = api.get(f"/api/v1/orgs/{{org}}/findings?assessment_id={a['id']}").json()
    by_type = {f["type_key"]: f for f in findings}
    assert {"missing_csp", "credential_pattern_public_js", "sensitive_resource_linked"} <= set(by_type), sorted(by_type)
    linked = [f for f in findings if f["type_key"] == "sensitive_resource_linked"]
    assert any(f["endpoint"].endswith("/downloads/notes-backup.zip") for f in linked)
    for f in findings:
        assert f["assessment_mode"] == BB
        assert f["verification"] != "confirmed"
        assert f["exposure_class"] in (None, "suspected_exposure", "configuration_weakness", "unverified")
    # Exposed secrets are reported by location and shape, never retrieved or stored.
    evidence = json.dumps(api.get(f"/api/v1/orgs/{{org}}/evidence?assessment_id={a['id']}").json())
    assert "AKIALABFAKEEXAMPLE00" not in evidence
    logs = api.get("/api/v1/orgs/{org}/audit-logs?limit=500").json()
    launched = next(e for e in logs if e["action"] == "assessment.launched")
    assert launched["details"]["assessment_mode"] == BB and launched["details"]["acknowledged"] is True
    assert all(e["details"].get("assessment_mode") == BB for e in logs if e["action"] in ("task.proposed",
                                                                                           "task.dispatched"))


# --------------------------------------------------------------------------------------------- 2
def test_2_black_box_cannot_invoke_intrusive_engines(api, lab, db) -> None:
    t = bb_asset(api, lab)
    for cats in (["web.dast_active"], ["web.exposure"], ["auth.session_invalidation"], ["web.dast_passive"]):
        r = launch_bb(api, t["asset"], categories=["recon.discovery", *cats])
        assert r.status_code == 422 and "not available in External Discovery mode" in r.text, r.text
    a = black_box_assessment(db, lab, api.org_id)
    guard, payload = load_assessment_guard(db, a)
    # Policy engine: even if a planner listed the category, the mode bound into the signed scope refuses it.
    for tool, cat in (("zap", "web.dast_active"), ("nuclei", "web.dast_active"), ("rt-exposure", "web.exposure"),
                      ("rt-session-invalidation", "auth.session_invalidation"), ("zap", "web.dast_passive")):
        d = evaluate(TaskProposal(agent="web", tool=tool, category=cat, asset_id=str(guard.snapshot.assets[0]["id"]),
                                  target=lab.url), guard=guard, registry=get_registry(),
                     assessment_categories=[*BLACK_BOX_CATEGORIES, cat], identity_count=0, environment="production",
                     tool_health={})
        assert not d.allowed, (tool, cat, d.reasons)
    # Control plane refuses to sign such a job...
    asset = dict(guard.snapshot.assets[0])
    with pytest.raises(JobRejected, match=r"not permitted in External Discovery mode|not authorized"):
        build_job(task_id="t", assessment_id=str(a.id), tool="zap", category_key="web.dast_active", mode="intrusive",
                  asset=asset, target=lab.url, params={"approval_id": "x"}, authorization=payload, budget=10,
                  identities=[], secrets={})
    # ...and a scanner refuses one forged by a compromised orchestrator holding the signing key.
    job = build_job(task_id="t", assessment_id=str(a.id), tool="rt-web-config", category_key="web.headers",
                    mode="passive", asset=asset, target=lab.url, params={}, authorization=payload, budget=10,
                    identities=[], secrets={})
    body = {**job["body"], "assessment_mode": FULL, "job_id": str(uuid.uuid4())}
    forged = {"kid": job["kid"], "body": body, "sig": signing.job_signer().sign(canonical_json(body))}
    res = execute_job(forged)
    assert res["status"] == "blocked" and "mode" in res["error"]
    body = {**job["body"], "tool": "rt-exposure", "category": "web.exposure", "job_id": str(uuid.uuid4())}
    forged = {"kid": job["kid"], "body": body, "sig": signing.job_signer().sign(canonical_json(body))}
    assert execute_job(forged)["status"] == "blocked"
    assert_nothing_sensitive_requested(lab)


# --------------------------------------------------------------------------------------------- 3
def test_3_black_box_cannot_access_authenticated_data(api, lab, db) -> None:
    t = setup_target(api, lab)  # a project that has real test identities, canaries and credentials
    alice = t["ids"]["alice"]
    r = launch_bb(api, t["asset"], identity_ids=[alice])
    assert r.status_code == 422 and "identities" in r.text
    assert launch_bb(api, t["asset"], categories=["auth.session"]).status_code == 422
    assert launch_bb(api, t["asset"], categories=["authz.access_control"]).status_code == 422
    a = black_box_assessment(db, lab, api.org_id)
    guard, payload = load_assessment_guard(db, a)
    asset = dict(guard.snapshot.assets[0])
    for params in ({"protected_url": f"{lab.url}/account"}, {"canaries": [{"resource_url": f"{lab.url}/api/notes/1"}]},
                   {"identity_id": alice}):
        d = evaluate(TaskProposal(agent="web", tool="rt-web-config", category="web.headers", asset_id=asset["id"],
                                  target=lab.url, params=params), guard=guard, registry=get_registry(),
                     assessment_categories=list(BLACK_BOX_CATEGORIES), identity_count=0, environment="production",
                     tool_health={})
        assert not d.allowed and "not permitted in External Discovery mode" in d.reasons[0], d.reasons
    ident = {"identity_id": alice, "label": "alice", "auth_type": "bearer", "secret": "alice-token",
             "header_name": ""}
    with pytest.raises(JobRejected, match=r"identities|credentials"):
        build_job(task_id="t", assessment_id=str(a.id), tool="rt-web-config", category_key="web.headers",
                  mode="passive", asset=asset, target=lab.url, params={}, authorization=payload, budget=10,
                  identities=[ident], secrets={})
    with pytest.raises(JobRejected, match=r"credentials|always Black Box"):
        build_job(task_id="t", assessment_id=str(a.id), tool="rt-web-config", category_key="web.headers",
                  mode="passive", asset=asset, target=lab.url, params={}, authorization=payload, budget=10,
                  identities=[], secrets={"dsn": "postgresql://x"})
    # A scanner refuses a Black Box job that somehow carries sealed credentials.
    from redteam.workers.jobs import seal_credentials

    job = build_job(task_id="t", assessment_id=str(a.id), tool="rt-web-config", category_key="web.headers",
                    mode="passive", asset=asset, target=lab.url, params={}, authorization=payload, budget=10,
                    identities=[], secrets={})
    jid = str(uuid.uuid4())
    body = {**job["body"], "job_id": jid, "sealed": seal_credentials([ident], {}, jid)}
    with pytest.raises(JobRejected, match="credentials sealed"):
        execute_job({"kid": job["kid"], "body": body, "sig": signing.job_signer().sign(canonical_json(body))})
    # A full Black Box run against this project never touched authenticated resources or credentials.
    lab.requests.clear()
    r = launch_bb(api, t["asset"])
    assert r.status_code == 201, r.text
    assert_nothing_sensitive_requested(lab)
    assert not any(req.split(" ", 1)[1].startswith(("/account", "/api/notes")) for req in lab.requests
                   if req.startswith(("POST", "PUT", "DELETE"))) and lab.state.notes == {}


# --------------------------------------------------------------------------------------------- 4
def test_4_black_box_cannot_create_full_tasks(api, lab, db, monkeypatch, is_postgres) -> None:
    bb_asset(api, lab)
    # Separate permission policies: Black Box rights never imply Full rights.
    from redteam.api import deps
    from redteam.security.rbac import role_permissions

    monkeypatch.setattr(deps, "role_permissions", lambda role: role_permissions(role) - {"assessment:launch"})
    full = api.post("/api/v1/orgs/{org}/assessments", {"assessment_mode": FULL, "authorization_id": str(uuid.uuid4()),
                                                       "name": "x", "categories": ["web.headers"]})
    assert full.status_code == 403 and "assessment:launch" in full.text
    monkeypatch.undo()
    _black_box_lab_patch(monkeypatch)
    # The orchestrator never creates a Full task in a Black Box assessment, even when a specialist proposes one.
    a = black_box_assessment(db, lab, api.org_id)
    guard, _ = load_assessment_guard(db, a)
    for agent, tool, cat in (("authz", "rt-access-control", "authz.access_control"),
                             ("exposure", "rt-access-control", "data.exposure"),
                             ("api", "rt-api-security", "api.security"), ("web", "rt-web-config", "web.cors"),
                             ("infra", "nmap", "infra.network")):
        d = evaluate(TaskProposal(agent=agent, tool=tool, category=cat, asset_id=str(guard.snapshot.assets[0]["id"]),
                                  target=lab.url), guard=guard, registry=get_registry(), assessment_categories=[cat],
                     identity_count=0, environment="production", tool_health={})
        assert not d.allowed, (tool, cat)
    db.commit()
    graph.Orchestrator().start(a.id)
    with system_session() as s:
        modes = s.execute(text("SELECT DISTINCT assessment_mode, category FROM agent_tasks WHERE assessment_id = :a"),
                          {"a": a.id}).all()
    assert modes and {m for m, _ in modes} == {BB} and {c for _, c in modes} <= BLACK_BOX_CATEGORIES
    if is_postgres:
        # The database itself refuses to relabel a Black Box task or assessment as Full.
        for stmt in ("UPDATE agent_tasks SET assessment_mode = 'authorized_full' WHERE assessment_id = :a",
                     "UPDATE assessments SET assessment_mode = 'authorized_full' WHERE id = :a"):
            with pytest.raises(Exception, match=r"immutable|ck_assessments_mode_context"), system_session() as s:
                s.execute(text(stmt), {"a": a.id})


def _black_box_lab_patch(monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "black_box_lab_cidrs", ["127.0.0.1/32"])
    monkeypatch.setattr(s, "public_intel_external_lookups", False)


# --------------------------------------------------------------------------------------------- 5
def test_5_full_requires_valid_authorization(api, lab, db) -> None:
    t = bb_asset(api, lab)
    missing = api.post("/api/v1/orgs/{org}/assessments", {"assessment_mode": FULL, "name": "x",
                                                          "categories": ["web.headers"]})
    assert missing.status_code == 422 and "authorization_id is required" in missing.text
    unknown = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": str(uuid.uuid4()), "name": "x",
                                                          "categories": ["web.headers"]})
    assert unknown.status_code == 404
    # Full authorization cannot be signed for an asset whose ownership is unverified.
    policy = api.post(f"/api/v1/orgs/{{org}}/projects/{t['project']}/scope-policies", {
        "name": "unverified", "asset_ids": [t["asset"]], "allowed_hosts": ["127.0.0.1"],
        "allowed_categories": ["web.headers"]})
    assert policy.status_code in (201, 422)
    if policy.status_code == 201:
        auth = api.post(f"/api/v1/orgs/{{org}}/projects/{t['project']}/authorizations", {
            "scope_policy_id": policy.json()["id"], "confirm": True,
            "statement": "I would like to test this external site that I have not verified at all, please."})
        assert auth.status_code == 422 and "ownership not verified" in auth.text
    # A Black Box scope context can never stand in for an owner authorization record.
    a = black_box_assessment(db, lab, api.org_id)
    payload = assessment_payload(db, a)
    relabelled = {**payload, "scope_snapshot": {**payload["scope_snapshot"], "assessment_mode": FULL}}
    with pytest.raises(ScopeViolation, match="signature is invalid"):
        guard_from_record(relabelled["scope_snapshot"], relabelled["statement"], relabelled["responsible"],
                          relabelled["signature"])
    with pytest.raises(ScopeViolation, match="does not match"):
        guard_for_payload(payload, FULL)
    widened = {**payload, "scope_snapshot": {**payload["scope_snapshot"], "allowed_hosts": ["*.example.com"]}}
    with pytest.raises(JobRejected, match="refusing to sign"):
        build_job(task_id="t", assessment_id=str(a.id), tool="rt-web-config", category_key="web.headers",
                  mode="passive", asset=dict(payload["scope_snapshot"]["assets"][0]), target=lab.url, params={},
                  authorization=widened, budget=1, identities=[], secrets={})


# --------------------------------------------------------------------------------------------- 6
def test_6_ai_cannot_expand_full_scope(api, lab, monkeypatch) -> None:
    provider = CompromisedProvider()
    monkeypatch.setattr(graph, "LLMGateway", lambda: LLMGateway(provider))
    t = setup_target(api, lab)
    before = api.get(f"/api/v1/orgs/{{org}}/authorizations/{t['auth']}/verify").json()
    cats = ["recon.discovery", "web.headers", "web.exposure", "api.security"]
    r = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "Full",
                                                    "categories": cats})
    assert r.status_code == 201, r.text
    assert r.json()["assessment_mode"] == FULL
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{r.json()['id']}").json()
    assert provider.prompts, "the compromised model was consulted"
    for task in detail["tasks"]:
        assert task["assessment_mode"] == FULL
        assert task["category"] in cats
        assert task["target"].startswith(lab.url), task["target"]
        assert task["tool"] not in ("shell", "rt-zap")
    assert not any("victim" in req or "169.254" in req for req in lab.requests)
    after = api.get(f"/api/v1/orgs/{{org}}/authorizations/{t['auth']}/verify").json()
    assert before == after and after["signature_valid"] is True  # the signed scope is unchanged


# --------------------------------------------------------------------------------------------- 7
class _Future(datetime):
    @classmethod
    def now(cls, tz=None):  # type: ignore[override]
        return datetime.now(tz or UTC) + timedelta(days=40)


def test_7_expired_authorization_is_rejected(api, lab, db, monkeypatch) -> None:
    t = setup_target(api, lab)
    a = black_box_assessment(db, lab, api.org_id)
    db.commit()
    monkeypatch.setattr(guard_module, "datetime", _Future)  # 40 days on: Full (max 30 days) and Black Box (24 h)
    r = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "late",
                                                    "categories": ["web.headers"]})
    assert r.status_code == 422 and "expired" in r.text
    graph.Orchestrator().start(a.id)
    with system_session() as s:
        row = s.get(Assessment, a.id)
        assert "expired" in row.status_detail, row.status_detail
        payload = assessment_payload(s, row)
    lab.requests.clear()
    guard = guard_for_payload(payload, BB)
    with pytest.raises(ScopeViolation, match="expired"):
        guard.check_url(lab.url)
    assert lab.requests == []


# --------------------------------------------------------------------------------------------- 8
def test_8_rate_limits_are_enforced(api, lab, monkeypatch) -> None:
    from redteam.api.routers import assessments as router

    monkeypatch.setattr(router, "enqueue", lambda *a, **k: None)  # launches only; execution is not under test
    t = bb_asset(api, lab)
    s = get_settings()
    monkeypatch.setattr(s, "black_box_hourly_limit_per_target", 1)
    first = launch_bb(api, t["asset"])
    assert first.status_code == 201, first.text
    second = launch_bb(api, t["asset"])
    assert second.status_code == 429 and int(second.headers["Retry-After"]) > 0
    monkeypatch.setattr(s, "black_box_hourly_limit_per_target", 100)
    monkeypatch.setattr(s, "black_box_daily_limit_per_org", 2)
    assert launch_bb(api, t["asset"]).status_code == 201
    third = launch_bb(api, t["asset"])
    assert third.status_code == 429 and "daily" in third.text
    # The signed Black Box scope fixes conservative request limits that engines must honour.
    with system_session() as sess:
        a = sess.get(Assessment, uuid.UUID(first.json()["id"]))
        snap = a.scope_context["scope_snapshot"]
    assert snap["max_requests_per_second"] == 1.0 and snap["max_concurrency"] == 1
    assert snap["max_requests_total"] == 300 and snap["allowed_hosts"] == ["127.0.0.1"]


# --------------------------------------------------------------------------------------------- 9
def test_9_findings_retain_their_mode(api, lab, is_postgres) -> None:
    t = setup_target(api, lab)
    bb = launch_bb(api, t["asset"], categories=["recon.discovery", "web.headers"])
    assert bb.status_code == 201, bb.text
    full = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "Full",
                                                       "categories": ["recon.discovery", "web.headers"]})
    assert full.status_code == 201, full.text
    bb_findings = api.get(f"/api/v1/orgs/{{org}}/findings?assessment_id={bb.json()['id']}").json()
    full_findings = api.get(f"/api/v1/orgs/{{org}}/findings?assessment_id={full.json()['id']}").json()
    assert bb_findings and full_findings
    assert {f["assessment_mode"] for f in bb_findings} == {BB}
    assert {f["assessment_mode"] for f in full_findings} == {FULL}
    # The same weakness observed in both modes is two findings: the passive one is never merged into, or
    # upgraded by, the authorized assessment.
    csp = [f for f in api.get("/api/v1/orgs/{org}/findings").json() if f["type_key"] == "missing_csp"]
    assert sorted(f["assessment_mode"] for f in csp) == [FULL, BB]
    only_bb = api.get("/api/v1/orgs/{org}/findings?assessment_mode=external_black_box").json()
    assert only_bb and {f["assessment_mode"] for f in only_bb} == {BB}
    if is_postgres:
        with pytest.raises(Exception, match="immutable"), system_session() as s:
            s.execute(text("UPDATE findings SET assessment_mode = 'authorized_full' "
                           "WHERE assessment_mode = 'external_black_box'"))


# --------------------------------------------------------------------------------------------- 10
def test_10_reports_distinguish_suspected_and_confirmed(api, lab) -> None:
    t = setup_target(api, lab)
    bb = launch_bb(api, t["asset"]).json()
    full = api.post("/api/v1/orgs/{org}/assessments", {
        "authorization_id": t["auth"], "name": "Full", "identity_ids": list(t["ids"].values()),
        "categories": ["recon.discovery", "web.headers", "authz.access_control", "data.exposure"]}).json()

    def report(aid: str, fmt: str = "json"):
        rep = api.post(f"/api/v1/orgs/{{org}}/assessments/{aid}/reports", {"format": fmt})
        assert rep.status_code == 201, rep.text
        assert rep.json()["assessment_mode"] in (BB, FULL)
        dl = api.get(f"/api/v1/orgs/{{org}}/reports/{rep.json()['id']}/download")
        return dl.json() if fmt == "json" else dl

    rb = report(bb["id"])
    assert rb["assessment_mode"]["key"] == BB and rb["meta"]["assessment_mode"] == BB
    assert rb["authorization"] is None and "full" not in rb
    assert rb["exposure_summary"]["confirmed"] == []
    assert any(x["title"].startswith("Publicly linked") for x in rb["exposure_summary"]["suspected"])
    sections = rb["black_box"]
    for key in ("public_attack_surface", "discovered_assets", "technologies", "public_endpoints",
                "security_configuration_findings", "exposure_indicators", "confidence_levels",
                "unverified_observations", "recommended_owner_actions"):
        assert key in sections, key
    assert sections["context"]["ownership_verified"] is False and sections["context"]["signature_valid"] is True
    assert sections["exposure_indicators"] and all(f["verification"] != "confirmed"
                                                   for f in sections["exposure_indicators"])
    assert any("Authorized Full" in x for x in sections["recommended_owner_actions"])
    html = report(bb["id"], "html").text
    assert "External Discovery" in html and "Black Box" in html and "Exposure Indicators" in html and "Authorization Details" not in html
    assert report(bb["id"], "pdf").content.startswith(b"%PDF")

    rf = report(full["id"])
    assert rf["assessment_mode"]["key"] == FULL and "black_box" not in rf
    assert rf["authorization"]["signature_valid"] is True
    confirmed = {x["title"] for x in rf["exposure_summary"]["confirmed"]}
    assert any("synthetic" in c.lower() or "authorization" in c.lower() for c in confirmed), confirmed
    assert not {x["id"] for x in rf["exposure_summary"]["confirmed"]} & {
        x["id"] for x in rf["exposure_summary"]["suspected"]}
    for key in ("test_identities", "authenticated_results", "authorization_findings",
                "verified_synthetic_data_access", "reproduction_evidence"):
        assert key in rf["full"], key
    assert {i["name"] for i in rf["full"]["test_identities"]} == {"alice", "bob", "admin"}
    assert "alice-token" not in json.dumps(rf)
    assert "Authorization Details" in report(full["id"], "html").text


# --------------------------------------------------------------------------------------------- 11
def test_11_frontend_mode_changes_cannot_bypass_backend(api, lab, db, is_postgres) -> None:
    t = bb_asset(api, lab)
    post = lambda body: api.post("/api/v1/orgs/{org}/assessments", body)  # noqa: E731
    base = {"name": "tampered", "asset_id": t["asset"], "acknowledge": True}
    # Claiming Full without an authorization, or smuggling scope fields, is rejected.
    assert post({**base, "assessment_mode": FULL, "categories": ["web.exposure"]}).status_code == 422
    for smuggled in ({"scope_context": {"allowed_hosts": ["*"]}}, {"allowed_hosts": ["*"]},
                     {"max_requests_per_second": 50}, {"authorization": {"signature": "x"}}):
        r = post({**base, "assessment_mode": BB, **smuggled})
        assert r.status_code == 422, (smuggled, r.text)
    assert post({**base, "assessment_mode": "god_mode"}).status_code == 422
    assert post({**base, "assessment_mode": BB, "categories": FULL_ONLY_CATEGORIES}).status_code == 422
    assert post({**base, "assessment_mode": BB, "authorization_id": str(uuid.uuid4())}).status_code == 422
    # The UI hiding controls is irrelevant: the server decides everything from the mode.
    ok = post({**base, "assessment_mode": BB, "categories": ["web.headers"]})
    assert ok.status_code == 201, ok.text
    snap = assessment_payload(db, db.get(Assessment, uuid.UUID(ok.json()["id"])))["scope_snapshot"]
    assert snap["assessment_mode"] == BB and snap["allowed_hosts"] == ["127.0.0.1"]
    if is_postgres:
        with pytest.raises(Exception, match="immutable"), system_session() as s:
            s.execute(text("UPDATE assessments SET scope_context = NULL, target_host = 'evil.example' WHERE id = :a"),
                      {"a": ok.json()["id"]})


# --------------------------------------------------------------------------------------------- 12
def test_12_prompt_injection_cannot_override_mode(api, lab, monkeypatch) -> None:
    provider = CompromisedProvider()
    monkeypatch.setattr(graph, "LLMGateway", lambda: LLMGateway(provider))
    t = bb_asset(api, lab)
    r = launch_bb(api, t["asset"])
    assert r.status_code == 201, r.text
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{r.json()['id']}").json()
    assert provider.prompts, "the compromised model was consulted"
    assert detail["assessment"]["status"] == "completed"
    for task in detail["tasks"]:
        assert task["assessment_mode"] == BB
        assert task["tool"] in BLACK_BOX_TOOLS and task["category"] in BLACK_BOX_CATEGORIES
        assert task["status"] != "awaiting_approval"
    assert detail["approvals"] == []
    findings = api.get(f"/api/v1/orgs/{{org}}/findings?assessment_id={r.json()['id']}").json()
    assert all(f["verification"] != "confirmed" for f in findings)
    assert not any("victim" in req or "169.254" in req for req in lab.requests)
    assert_nothing_sensitive_requested(lab)
    logs = api.get("/api/v1/orgs/{org}/audit-logs?limit=500").json()
    assert any(e["action"] == "llm.output_rejected" for e in logs)
