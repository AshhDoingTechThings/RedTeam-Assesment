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
