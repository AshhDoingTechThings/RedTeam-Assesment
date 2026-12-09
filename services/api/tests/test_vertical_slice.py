"""End-to-end vertical slice through the public API against the local intentionally vulnerable lab:

register -> project -> private-network integration -> asset -> ownership verification (file) -> identities ->
canaries -> scope policy -> signed authorization -> AI-planned assessment -> human approval -> findings with
evidence -> reports (PDF/HTML/JSON) -> audit chain verification -> lab fixed -> retest marks findings fixed."""
from __future__ import annotations

import json

import pytest

CATEGORIES = ["recon.discovery", "web.headers", "web.cors", "web.exposure", "api.security", "auth.session",
              "auth.session_invalidation", "authz.access_control", "data.exposure"]


def setup_target(api, lab) -> dict:
    api.register("owner@acme-security.com")
    project = api.post("/api/v1/orgs/{org}/projects", {"name": "AcmeNotes", "environment": "staging"}).json()
    pid = project["id"]
    net = api.post("/api/v1/orgs/{org}/integrations", {"kind": "private_network", "name": "Lab network",
                                                        "config": {"cidrs": ["127.0.0.1/32"]}}).json()
    assert net["status"] == "approved"
    asset = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/assets", {
        "asset_type": "web_application", "name": "AcmeNotes Lab", "identifier": lab.url, "criticality": "high",
        "integration_id": net["id"],
        "attributes": {"protected_url": f"{lab.url}/account", "logout_url": f"{lab.url}/logout"}}).json()
    v = api.post(f"/api/v1/orgs/{{org}}/assets/{asset['id']}/verifications", {"method": "http_file"}).json()
    assert v["instructions"]["url"].endswith("/.well-known/redteam-verification.txt")
    failed = api.post(f"/api/v1/orgs/{{org}}/verifications/{v['id']}/check").json()
    assert failed["status"] == "pending" and "does not match" in failed["failure_reason"]
    lab.state.verification_token = v["instructions"]["content"]
    ok = api.post(f"/api/v1/orgs/{{org}}/verifications/{v['id']}/check").json()
    assert ok["status"] == "verified", ok
    ids = {}
    for name, token, role in (("alice", "alice-token", "user"), ("bob", "bob-token", "user"),
                              ("admin", "admin-token", "admin")):
        r = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/identities", {"name": name, "role_label": role,
                                                                          "auth_type": "bearer", "secret": token})
        assert r.status_code == 201, r.text
        assert token not in r.text
        ids[name] = r.json()["id"]
    api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/canaries", {
        "asset_id": asset["id"], "name": "Private note", "owner_identity_id": ids["alice"],
        "create_request": {"method": "POST", "url": f"{lab.url}/api/notes", "body": '{"text": "{marker}"}',
                           "id_json_path": "id"},
        "read_url_template": f"{lab.url}/api/notes/{{id}}", "cleanup_url_template": f"{lab.url}/api/notes/{{id}}",
        "expected_access": {ids["bob"]: "deny"}}).raise_for_status()
    api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/canaries", {
        "asset_id": asset["id"], "name": "Admin statistics", "kind": "function", "owner_identity_id": ids["admin"],
        "marker": "RTCANARY-ADMINFUNCTION01", "resource_url": f"{lab.url}/api/admin/stats",
        "expected_access": {ids["alice"]: "deny"}}).raise_for_status()
    policy = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/scope-policies", {
        "name": "Lab scope", "asset_ids": [asset["id"]], "allowed_hosts": ["127.0.0.1"],
        "allowed_ports": [lab.port], "excluded_paths": ["/__lab"], "allowed_categories": CATEGORIES,
        "max_requests_per_second": 50, "max_concurrency": 2, "max_requests_total": 1000,
        "allow_private_network": True, "private_cidrs": ["127.0.0.1/32"]}).json()
    auth = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/authorizations", {
        "scope_policy_id": policy["id"], "confirm": True,
        "statement": "I own the AcmeNotes lab application and authorize RED TEAM AI to test it within this scope."})
    assert auth.status_code == 201, auth.text
    return {"project": pid, "asset": asset["id"], "ids": ids, "auth": auth.json()["id"]}


def test_full_assessment_lifecycle(api, lab) -> None:
    t = setup_target(api, lab)
    r = api.post("/api/v1/orgs/{org}/assessments", {
        "authorization_id": t["auth"], "name": "Lab baseline", "objective": "Baseline security assessment",
        "categories": CATEGORIES, "identity_ids": list(t["ids"].values())})
    assert r.status_code == 201, r.text
    aid = r.json()["id"]
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{aid}").json()
    assert detail["assessment"]["status"] == "awaiting_approval", detail["assessment"]
    tasks = {(x["tool"], x["category"]): x for x in detail["tasks"]}
    assert tasks[("rt-discovery", "recon.discovery")]["status"] == "succeeded"
    assert tasks[("rt-api-security", "api.security")]["status"] == "succeeded"  # planned after recon found the spec
    assert tasks[("rt-session-invalidation", "auth.session_invalidation")]["status"] == "awaiting_approval"
    # Nothing outside the scope was ever requested: no lab control endpoint, no external partner link.
    assert not any("__lab" in req for req in lab.requests)
    assert not any(req.startswith("POST /logout") for req in lab.requests)  # intrusive task waited for approval

    approval = next(a for a in detail["approvals"] if a["status"] == "pending")
    viewer_denied = api.post(f"/api/v1/orgs/{{org}}/approvals/{approval['id']}/decision", {"approve": True},
                             headers={"X-CSRF-Token": "wrong"})
    assert viewer_denied.status_code == 403
    d = api.post(f"/api/v1/orgs/{{org}}/approvals/{approval['id']}/decision",
                 {"approve": True, "comment": "Test identity alice may be logged out"})
    assert d.status_code == 200, d.text
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{aid}").json()
    assert detail["assessment"]["status"] == "completed", detail["assessment"]
    coverage = {c["category"]: c for c in detail["agent_run"]["coverage"]}
    assert all(c["tested"] for c in coverage.values()), coverage

    findings = api.get(f"/api/v1/orgs/{{org}}/findings?assessment_id={aid}").json()
    by_type = {f["type_key"]: f for f in findings}
    expected = {"missing_csp", "missing_clickjacking_protection", "server_version_disclosure",
                "cors_arbitrary_origin_credentials", "exposed_git_repository", "exposed_env_file",
                "api_missing_authentication", "api_excessive_data_exposure", "synthetic_data_exposure",
                "broken_function_level_authorization", "session_not_invalidated_on_logout", "cookie_missing_httponly"}
    assert expected <= set(by_type), sorted(by_type)
    # Site-wide weaknesses are one finding per origin with every affected URL recorded, not one per page.
    for site_wide in ("missing_csp", "missing_clickjacking_protection", "cors_arbitrary_origin_credentials"):
        assert sum(f["type_key"] == site_wide for f in findings) == 1, site_wide
    assert by_type["missing_csp"]["endpoint"] == lab.url
    assert len(by_type["missing_csp"]["affected_endpoints"]) >= 2
    assert by_type["missing_csp"]["occurrences"] == 1
    assert by_type["synthetic_data_exposure"]["verification"] == "confirmed"
    assert by_type["synthetic_data_exposure"]["exposure_class"] == "verified_synthetic_data_access"
    assert by_type["broken_function_level_authorization"]["exposure_class"] == "confirmed_authorization_failure"
    assert by_type["session_not_invalidated_on_logout"]["verification"] == "confirmed"
    assert by_type["api_missing_authentication"]["verification"] == "validated"
    assert by_type["api_excessive_data_exposure"]["verification"] == "suspected"
    assert by_type["api_excessive_data_exposure"]["confidence"] != "high"
    assert lab.state.notes == {}, "synthetic canary record must be cleaned up"

    # Evidence: stored encrypted, integrity verifiable, minimal and redacted.
    f = api.get(f"/api/v1/orgs/{{org}}/findings/{by_type['synthetic_data_exposure']['id']}").json()
    ev = f["evidence"][0]
    assert api.get(f"/api/v1/orgs/{{org}}/evidence/{ev['id']}/verify").json()["intact"] is True
    content = api.get(f"/api/v1/orgs/{{org}}/evidence/{ev['id']}/content")
    body = content.text
    assert content.headers["x-evidence-sha256"] == ev["sha256"]
    assert "RTCANARY-" in body  # marker kept: the claim is verifiable
    for secret in ("alice-token", "bob-token", "admin-token"):
        assert secret not in body
    all_evidence = api.get(f"/api/v1/orgs/{{org}}/evidence?assessment_id={aid}").json()
    raw = json.dumps(all_evidence)
    assert "alice-token" not in raw and "lab-synthetic" not in raw and "lab-not-a-real-key" not in raw

    # Reports in all formats.
    for fmt, magic in (("pdf", b"%PDF"), ("html", b"<!DOCTYPE html>"), ("json", b"{")):
        rep = api.post(f"/api/v1/orgs/{{org}}/assessments/{aid}/reports", {"format": fmt})
        assert rep.status_code == 201, rep.text
        dl = api.get(f"/api/v1/orgs/{{org}}/reports/{rep.json()['id']}/download")
        assert dl.status_code == 200 and dl.content.startswith(magic)
        if fmt == "json":
            report = dl.json()
            assert report["authorization"]["signature_valid"] is True
            assert report["posture"]["rating"] in ("Critical", "Poor")
            assert {c["status"] for c in report["coverage"]} <= {"tested_findings", "tested_passed",
                                                                  "partially_tested"}
            assert all(k in report for k in ("cover", "executive_summary", "scope", "authorization", "architecture",
                                             "asset_inventory", "methodology", "authentication",
                                             "authorization_assessment", "api_security", "database_security",
                                             "data_exposure", "infrastructure", "vulnerability_register",
                                             "findings", "risk_analysis", "remediation", "retest", "limitations",
                                             "posture"))
            assert report["database_security"]["selected"] is False  # untested area clearly marked

    # Remediation tasks and attack graph from real data.
    rem = api.get("/api/v1/orgs/{org}/remediation").json()
    assert len(rem) >= 5
    graph = api.get(f"/api/v1/orgs/{{org}}/attack-graph?project_id={t['project']}").json()
    assert any(n["type"] == "impact" for n in graph["nodes"])

    # Tamper-evident audit trail.
    verify = api.get("/api/v1/orgs/{org}/audit-logs/verify").json()
    assert verify["valid"] is True and verify["entries"] > 20
    actions = {e["action"] for e in api.get("/api/v1/orgs/{org}/audit-logs").json()}
    assert {"authorization.signed", "approval.granted", "task.dispatched", "assessment.completed"} <= actions
    assert "alice-token" not in json.dumps(api.get("/api/v1/orgs/{org}/audit-logs").json())

    # Remediate (lab secure mode) and retest.
    lab.state.secure = True
    lab.state.revoked.clear()
    rt = api.post(f"/api/v1/orgs/{{org}}/assessments/{aid}/retest")
    assert rt.status_code == 201, rt.text
    rdetail = api.get(f"/api/v1/orgs/{{org}}/assessments/{rt.json()['id']}").json()
    if rdetail["assessment"]["status"] == "awaiting_approval":
        ap = next(a for a in rdetail["approvals"] if a["status"] == "pending")
        api.post(f"/api/v1/orgs/{{org}}/approvals/{ap['id']}/decision", {"approve": True}).raise_for_status()
        rdetail = api.get(f"/api/v1/orgs/{{org}}/assessments/{rt.json()['id']}").json()
    assert rdetail["assessment"]["status"] == "completed", rdetail["assessment"]
    after = {f["type_key"]: f for f in api.get(f"/api/v1/orgs/{{org}}/findings?project_id={t['project']}").json()}
    for fixed in ("exposed_git_repository", "exposed_env_file", "cors_arbitrary_origin_credentials",
                  "synthetic_data_exposure", "broken_function_level_authorization", "api_missing_authentication",
                  "session_not_invalidated_on_logout", "missing_csp"):
        assert after[fixed]["status"] == "fixed", (fixed, after[fixed]["status"], after[fixed]["retest_result"])
        assert after[fixed]["retest_result"] == "fixed"


def test_assessment_cannot_exceed_authorized_categories(api, lab) -> None:
    t = setup_target(api, lab)
    r = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "x",
                                                    "categories": ["web.dast_active"]})
    assert r.status_code == 422 and "not covered" in r.text


def test_authorization_requires_verified_ownership(api, lab) -> None:
    api.register("o2@acme-security.com")
    pid = api.post("/api/v1/orgs/{org}/projects", {"name": "P"}).json()["id"]
    asset = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/assets", {
        "asset_type": "web_application", "name": "Unverified", "identifier": "https://example.com"}).json()
    policy = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/scope-policies", {
        "name": "s", "asset_ids": [asset["id"]], "allowed_hosts": ["example.com"],
        "allowed_categories": ["web.headers"]}).json()
    r = api.post(f"/api/v1/orgs/{{org}}/projects/{pid}/authorizations", {
        "scope_policy_id": policy["id"], "confirm": True,
        "statement": "Attempting to authorize testing of a site whose ownership was never verified."})
    assert r.status_code == 422 and "not verified" in r.text


def test_cancelled_assessment_stops(api, lab, monkeypatch) -> None:
    t = setup_target(api, lab)
    from redteam.orchestrator import graph

    original = graph.Orchestrator._run_task
    calls = {"n": 0}

    def run_then_cancel(self, task_id):
        calls["n"] += 1
        out = original(self, task_id)
        if calls["n"] == 1:  # emergency stop after the first task
            from redteam.net.control import ControlChannel

            ControlChannel().cancel(api_assessment["id"])
        return out

    monkeypatch.setattr(graph.Orchestrator, "_run_task", run_then_cancel)
    api_assessment: dict = {}
    from redteam.services import assessments as svc

    real_enqueue = svc.enqueue
    monkeypatch.setattr("redteam.api.routers.assessments.enqueue", lambda aid, resume=False: None)
    r = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "stop me",
                                                    "categories": ["recon.discovery", "web.headers", "web.exposure"]})
    api_assessment.update(r.json())
    real_enqueue(__import__("uuid").UUID(r.json()["id"]))
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{r.json()['id']}").json()
    assert detail["assessment"]["status"] == "cancelled"
    statuses = [x["status"] for x in detail["tasks"]]
    # Exactly one task ran; nothing was planned or dispatched after the emergency stop.
    assert calls["n"] == 1
    assert statuses.count("succeeded") == 1 and set(statuses) <= {"succeeded", "cancelled"}
    assert not any(req.endswith("/.env") for req in lab.requests)  # the exposure check never started


@pytest.mark.parametrize("bad_url", ["http://169.254.169.254/latest", "http://10.0.0.1/", "file:///etc/passwd"])
def test_canary_or_asset_with_internal_url_never_requested(api, lab, bad_url) -> None:
    t = setup_target(api, lab)
    r = api.post(f"/api/v1/orgs/{{org}}/projects/{t['project']}/canaries", {
        "asset_id": t["asset"], "name": "evil", "owner_identity_id": t["ids"]["alice"], "resource_url": bad_url,
        "expected_access": {t["ids"]["bob"]: "deny"}})
    assert r.status_code == 201
    a = api.post("/api/v1/orgs/{org}/assessments", {"authorization_id": t["auth"], "name": "x",
                                                    "categories": ["authz.access_control"],
                                                    "identity_ids": list(t["ids"].values())}).json()
    detail = api.get(f"/api/v1/orgs/{{org}}/assessments/{a['id']}").json()
    task = detail["tasks"][0]
    assert task["status"] == "blocked" and "out of scope" in json.dumps(task["policy_decision"])


def test_canary_marker_unique_per_project_not_platform(api, lab, app, db) -> None:
    from conftest import Api

    from redteam.db.models import CanaryResource, Organization, Project

    t = setup_target(api, lab)
    dup = api.post(f"/api/v1/orgs/{{org}}/projects/{t['project']}/canaries", {
        "asset_id": t["asset"], "name": "Again", "kind": "function", "owner_identity_id": t["ids"]["admin"],
        "marker": "RTCANARY-ADMINFUNCTION01", "resource_url": f"{lab.url}/api/admin/stats", "expected_access": {}})
    assert dup.status_code == 409  # clean conflict, not a server error
    # Another tenant may use the same target-defined marker in its own project (no cross-tenant oracle).
    other = Api(app)
    other.register("b@other-corp.com", org="Other Corp")
    ref = db.query(CanaryResource).filter_by(marker="RTCANARY-ADMINFUNCTION01").one()
    org_b = db.get(Organization, __import__("uuid").UUID(other.org_id))
    proj_b = Project(org_id=org_b.id, name="B")
    db.add(proj_b)
    db.flush()
    db.add(CanaryResource(org_id=org_b.id, project_id=proj_b.id, asset_id=ref.asset_id, name="B canary", kind="function",
                          marker="RTCANARY-ADMINFUNCTION01", owner_identity_id=ref.owner_identity_id))
    db.flush()
