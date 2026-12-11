"""Two-axis engagements (knowledge mode x authorization scope), specialist-agent permission policies, the
attack-path engine and the operator console - exercised end to end against the local lab only."""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from test_modes import _black_box_lab_patch, bb_asset, launch_bb
from test_vertical_slice import setup_target

from redteam.db.base import system_session
from redteam.integrations.registry import get_registry
from redteam.policy.engine import TaskProposal, evaluate
from redteam.scope.context import load_assessment_guard
from redteam.security import signing
from redteam.security.crypto import canonical_json
from redteam.workers.jobs import JobRejected, build_job, execute_job, seal_credentials

SPEC_AGENTS = {"Reconnaissance Agent", "Web Application Security Agent", "API Security Agent",
               "Authentication Security Agent", "Authorization Security Agent", "Database Security Agent",
               "Cloud Security Agent", "Infrastructure Security Agent", "Attack Path Intelligence Agent",
               "Evidence Verification Agent", "Risk Analysis Agent", "Remediation Agent"}


@pytest.fixture(autouse=True)
def _lab(monkeypatch):
    _black_box_lab_patch(monkeypatch)


def launch_full(api, t, **body):
    return api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "Engagement", **body})


def test_authorized_black_box_runs_active_testing_without_internal_knowledge(api, lab) -> None:
    """Black Box is a knowledge level, not a passive restriction: an authorized Black Box engagement runs active
    external testing (sensitive-file verification, API checks) with no identities or source code."""
    t = setup_target(api, lab)
    r = launch_full(api, t, knowledge_mode="black_box",
                    categories=["recon.discovery", "web.headers", "web.exposure", "api.security"])
    assert r.status_code == 201, r.text
    a = r.json()
    assert (a["authorization_scope"], a["knowledge_mode"], a["assessment_mode"]) == (
        "authorized_adversarial", "black_box", "authorized_full")
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{a['id']}").json()
    assert detail["assessment"]["status"] == "completed", detail["assessment"]
    tasks = {(x["tool"], x["category"]): x for x in detail["tasks"]}
    assert tasks[("rt-exposure", "web.exposure")]["status"] == "succeeded"  # active check ran
    assert all(x["knowledge_mode"] == "black_box" for x in detail["tasks"])
    findings = {f["type_key"]: f for f in api.get(f"/api/v1/orgs/{{org}}/findings?assessment_id={a['id']}").json()}
    assert {"exposed_git_repository", "exposed_env_file"} <= set(findings)
    assert findings["exposed_git_repository"]["verification"] in ("validated", "confirmed")
    assert all(f["knowledge_mode"] == "black_box" for f in findings.values())
    # ...but nothing that needs internal knowledge: identities and identity categories are refused.
    assert launch_full(api, t, knowledge_mode="black_box", categories=["web.headers"],
                       identity_ids=[t["ids"]["alice"]]).status_code == 422
    r = launch_full(api, t, knowledge_mode="black_box", categories=["authz.access_control"])
    assert r.status_code == 422 and "Grey Box" in r.text


def test_grey_and_white_box_knowledge_levels(api, lab) -> None:
    t = setup_target(api, lab)
    grey = launch_full(api, t, knowledge_mode="grey_box", categories=["authz.access_control"],
                       identity_ids=list(t["ids"].values()))
    assert grey.status_code == 201 and grey.json()["knowledge_mode"] == "grey_box", grey.text
    # Backward compatible: callers that do not name a knowledge level get the one their request implies.
    inferred = launch_full(api, t, categories=["web.headers"], identity_ids=[t["ids"]["bob"]])
    assert inferred.status_code == 201 and inferred.json()["knowledge_mode"] == "grey_box"
    assert launch_full(api, t, categories=["web.headers"]).json()["knowledge_mode"] == "black_box"
    # Source code / internal credentials are White Box knowledge.
    from redteam.policy.modes import knowledge_violations

    assert knowledge_violations("grey_box", category="code.sast")
    assert not knowledge_violations("white_box", category="code.sast")
    assert knowledge_violations("grey_box", secrets=True) and not knowledge_violations("white_box", secrets=True)
    # External Discovery is always Black Box.
    t2 = bb_asset(api, lab, register=False, project=t["project"])
    r = launch_bb(api, t2["asset"], knowledge_mode="grey_box")
    assert r.status_code == 422 and "always Black Box" in r.text
    r = api.post("/api/v1/orgs/{org}/assessments", {"authorization_scope": "external_discovery",
                                                    "assessment_mode": "authorized_full", "asset_id": t2["asset"],
                                                    "name": "x", "acknowledge": True})
    assert r.status_code == 422 and "disagree" in r.text


def test_knowledge_is_bound_into_signed_jobs_and_rechecked_by_scanner(api, lab, db) -> None:
    t = setup_target(api, lab)
    a_id = launch_full(api, t, knowledge_mode="black_box", categories=["web.headers"]).json()["id"]
    from redteam.db.models import Assessment

    a = db.get(Assessment, uuid.UUID(a_id))
    guard, payload = load_assessment_guard(db, a)
    asset = dict(guard.snapshot.assets[0])
    ident = {"identity_id": t["ids"]["alice"], "label": "alice", "auth_type": "bearer", "secret": "alice-token",
             "header_name": ""}
    with pytest.raises(JobRejected, match="Black Box"):
        build_job(task_id="t", assessment_id=a_id, tool="rt-web-config", category_key="web.headers", mode="passive",
                  asset=asset, target=lab.url, params={}, authorization=payload, budget=5, identities=[ident],
                  secrets={}, knowledge_mode="black_box")
    job = build_job(task_id="t", assessment_id=a_id, tool="rt-web-config", category_key="web.headers",
                    mode="passive", asset=asset, target=lab.url, params={}, authorization=payload, budget=5,
                    identities=[], secrets={}, knowledge_mode="black_box")
    assert job["body"]["knowledge_mode"] == "black_box"
    # A compromised orchestrator holding the signing key seals credentials into a Black Box job: refused.
    jid = str(uuid.uuid4())
    body = {**job["body"], "job_id": jid, "sealed": seal_credentials([ident], {}, jid)}
    with pytest.raises(JobRejected, match="more internal knowledge"):
        execute_job({"kid": job["kid"], "body": body, "sig": signing.job_signer().sign(canonical_json(body))})
    body = {k: v for k, v in job["body"].items() if k != "knowledge_mode"} | {"job_id": str(uuid.uuid4())}
    with pytest.raises(JobRejected, match="knowledge mode"):
        execute_job({"kid": job["kid"], "body": body, "sig": signing.job_signer().sign(canonical_json(body))})


def test_each_agent_has_a_tool_registry_and_permission_policy(api, lab, db) -> None:
    api.register("lead@acme-security.com")
    agents = api.get("/api/v1/catalog/agents").json()
    names = {x["name"] for x in agents}
    assert names >= SPEC_AGENTS, SPEC_AGENTS - names
    assert "Chief Security Intelligence Agent" in names
    testing = [x for x in agents if x.get("kind") == "testing"]
    assert testing and all(x["tools"] and x["categories"] and x["permissions"] for x in testing)
    assert all(not x["tools"] for x in agents if x.get("kind") == "analysis")
    # The policy engine refuses a proposal outside the proposing agent's own registry.
    t = bb_asset(api, lab, register=False)
    from redteam.db.models import Asset, Membership
    from redteam.services.assessments import create_black_box_assessment

    asset = db.get(Asset, uuid.UUID(t["asset"]))
    user_id = db.query(Membership.user_id).filter(Membership.org_id == asset.org_id).first()[0]
    a = create_black_box_assessment(db, asset=asset, name="x", objective="", categories=[], user_id=user_id,
                                    acknowledged=True)
    guard, _ = load_assessment_guard(db, a)

    def decide(agent: str, tool: str, cat: str):
        return evaluate(TaskProposal(agent=agent, tool=tool, category=cat, asset_id=t["asset"], target=lab.url),
                        guard=guard, registry=get_registry(), assessment_categories=[cat], identity_count=0,
                        environment="production", tool_health={}, knowledge_mode="black_box")

    assert decide("intel", "rt-public-intel", "public.dns").allowed
    assert not decide("intel", "rt-web-config", "web.headers").allowed  # wrong agent for the tool
    assert not decide("recon", "rt-public-intel", "public.dns").allowed
    assert not decide("chief", "rt-discovery", "recon.discovery").allowed  # the chief delegates, never runs tools
    assert not decide("ghost", "rt-discovery", "recon.discovery").allowed


def test_attack_paths_separate_verified_from_hypothetical(api, lab) -> None:
    t = setup_target(api, lab)
    r = launch_full(api, t, knowledge_mode="grey_box", identity_ids=list(t["ids"].values()),
                    categories=["recon.discovery", "web.headers", "web.exposure", "authz.access_control",
                                "data.exposure"])
    assert r.status_code == 201, r.text
    aid = r.json()["id"]
    g = api.get(f"/api/v1/orgs/{{org}}/assessments/{aid}/attack-graph").json()
    kinds = {n["kind"] for n in g["nodes"]}
    assert {"attacker", "asset", "entry_point", "auth_boundary", "vulnerability", "data_resource",
            "control_failure"} <= kinds, kinds
    verified = [p for p in g["paths"] if p["status"] == "verified"]
    hypothetical = [p for p in g["paths"] if p["status"] == "hypothetical"]
    assert verified and any(p["reaches_data"] for p in verified)
    assert all(p["risk_score"] == 0.0 for p in hypothetical)  # speculation never raises risk
    assert all(s["evidence_backed"] for p in verified for s in p["steps"])
    assert g["summary"]["verified_risk_score"] == max(p["risk_score"] for p in verified) > 0
    assert g["summary"]["confirmed_vulnerabilities"] >= 1
    # A chain's link is inferred, never claimed as demonstrated, and hardening gaps never enable a chain.
    chains = [p for p in g["paths"] if p["kind"] == "chain"]
    assert all(p["link"] == "inferred" for p in chains)
    type_of = {n["finding_id"]: n["type_key"] for n in g["nodes"] if n["kind"] == "vulnerability"}
    hardening = {"missing_csp", "cookie_missing_httponly", "server_version_disclosure", "x_powered_by_disclosure"}
    assert not any(type_of[p["steps"][0]["finding_id"]] in hardening for p in chains)
    assert all(p["risk_score"] <= max(v["cvss"] for v in g["nodes"] if v["kind"] == "vulnerability")
               for p in chains)
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{aid}").json()
    assert detail["agent_run"] is not None
    logs = api.get("/api/v1/orgs/{org}/audit-logs?limit=500").json()
    assert any(e["action"] == "attack_paths.analyzed" for e in logs)
    assert any(e["action"] == "risk.prioritized" for e in logs)

    # A passive External Discovery run has indicators only: nothing confirmed, no verified path to data.
    bb = launch_bb(api, t["asset"], categories=["recon.discovery", "web.headers", "public.exposure_indicators"])
    gb = api.get(f"/api/v1/orgs/{{org}}/assessments/{bb.json()['id']}/attack-graph").json()
    assert gb["summary"]["confirmed_vulnerabilities"] == 0
    assert not any(p["reaches_data"] and p["status"] == "verified" for p in gb["paths"])


def test_operator_console_and_emergency_stop(api, lab, monkeypatch, is_postgres) -> None:
    from redteam.api.routers import assessments as router

    monkeypatch.setattr(router, "enqueue", lambda *a, **k: None)  # leave them queued
    t = setup_target(api, lab)
    ids = [launch_full(api, t, knowledge_mode=k, categories=["web.headers"]).json()["id"]
           for k in ("black_box", "grey_box")]
    t2 = bb_asset(api, lab, register=False, project=t["project"])
    ids.append(launch_bb(api, t2["asset"]).json()["id"])
    console = api.get("/api/v1/orgs/{org}/operator/console").json()
    eng = {e["id"]: e for e in console["engagements"]}
    assert set(ids) <= set(eng)
    assert {eng[i]["knowledge_mode"] for i in ids} == {"black_box", "grey_box"}
    assert {eng[i]["authorization_scope"] for i in ids} == {"authorized_adversarial", "external_discovery"}
    assert all(eng[i]["authorization"]["state"] == "valid" for i in ids)
    for key in ("phase", "agents", "running_tools", "findings", "evidence_items", "resources", "pending_approvals"):
        assert key in eng[ids[0]]
    assert console["can_emergency_stop"] is True
    # Permission is enforced server-side.
    from redteam.api import deps
    from redteam.security.rbac import role_permissions

    monkeypatch.setattr(deps, "role_permissions", lambda role: role_permissions(role) - {"operator:emergency_stop"})
    assert api.post("/api/v1/orgs/{org}/operator/emergency-stop").status_code == 403
    monkeypatch.setattr(deps, "role_permissions", role_permissions)
    stop = api.post("/api/v1/orgs/{org}/operator/emergency-stop")
    assert stop.status_code == 200 and set(ids) <= set(stop.json()["cancelled"])
    for i in ids:
        assert api.get(f"/api/v1/orgs/{{org}}/assessments/{i}").json()["assessment"]["status"] == "cancelled"
    assert api.get("/api/v1/orgs/{org}/operator/console").json()["engagements"] == []
    logs = api.get("/api/v1/orgs/{org}/audit-logs?limit=500").json()
    assert any(e["action"] == "operator.emergency_stop" for e in logs)
    if is_postgres:
        with pytest.raises(Exception, match="immutable"), system_session() as s:
            s.execute(text("UPDATE assessments SET knowledge_mode = 'white_box' WHERE id = :a"), {"a": ids[0]})


def test_mode_catalog_serves_the_enforced_limits(api) -> None:
    from redteam.policy.modes import BLACK_BOX_CATEGORIES, AssessmentMode, policy
    from redteam.services.assessments import BLACK_BOX_ACKNOWLEDGEMENT

    assert api.get("/api/v1/catalog/modes").status_code == 401
    api.register("catalog@acme-security.com")
    m = api.get("/api/v1/catalog/modes").json()
    ed = m["external_discovery"]
    p = policy(AssessmentMode.external_black_box)
    assert set(ed["categories"]) == set(BLACK_BOX_CATEGORIES)
    assert ed["acknowledgement"] == BLACK_BOX_ACKNOWLEDGEMENT
    assert (ed["rate_limit_rps"], ed["request_budget"]) == (p.max_requests_per_second, p.max_requests_total)
    assert ed["asset_types"] == ["web_application", "api"]
    assert m["category_min_knowledge"]["authz.access_control"] == "grey_box"
    assert m["category_min_knowledge"]["code.sast"] == "white_box"
    assert {s["label"] for s in m["scopes"]} == {"External Discovery", "Authorized Adversarial Testing"}
