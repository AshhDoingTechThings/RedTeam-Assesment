"""Scoped HTTP client (rate limits, Retry-After, redirects, cancellation), sandboxed executor, signed scanner
jobs, tool adapter parsers and the security policy engine."""
from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from redteam.integrations.base import HealthStatus, ResourceLimits
from redteam.integrations.executor import ExecutionError, ExecutionTimeout, run_sandboxed
from redteam.integrations.external.code_scanners import parse_gitleaks, parse_semgrep, parse_trivy
from redteam.integrations.external.web_scanners import parse_nuclei, parse_zap_alerts
from redteam.integrations.registry import get_registry
from redteam.net.control import (
    AssessmentCancelled,
    BudgetExhausted,
    RateController,
    RequestBudget,
    TargetRateLimited,
)
from redteam.net.http import IdentityMaterial, ScopedHttpClient
from redteam.policy.engine import TaskProposal, evaluate
from redteam.scope.guard import AUTH_SIGNATURE_PURPOSE, ScopeGuard, ScopeSnapshot, snapshot_payload
from redteam.security.crypto import sign


def lab_snapshot(**kw) -> ScopeSnapshot:
    now = datetime.now(UTC)
    base = {"authorization_id": "auth-1", "org_id": "o", "project_id": "p", "environment": "staging",
                "assets": ({"id": "a1", "type": "web_application", "identifier": "http://127.0.0.1:9", "name": "lab",
                         "criticality": "high", "attributes": {}},),
                "allowed_hosts": ("127.0.0.1",), "allowed_ports": (9,), "allowed_path_prefixes": ("/",), "excluded_paths": (),
                "allowed_categories": ("web.headers", "web.exposure", "auth.session_invalidation"),
                "max_requests_per_second": 50, "max_concurrency": 2, "max_requests_total": 100, "allow_private_network": True,
                "private_cidrs": ("127.0.0.1/32",), "valid_from": (now - timedelta(minutes=5)).isoformat(),
                "expires_at": (now + timedelta(hours=1)).isoformat()}
    base.update(kw)
    return ScopeSnapshot(**base)


def client(handler, *, budget: int = 50, cancel=lambda: False) -> ScopedHttpClient:
    slept: list[float] = []
    rate = RateController(50, 2, sleep=slept.append, cancel_check=cancel)
    c = ScopedHttpClient(ScopeGuard(lab_snapshot()), budget=RequestBudget(budget), rate=rate, cancel_check=cancel,
                         transport=httpx.MockTransport(handler))
    c.slept = slept  # type: ignore[attr-defined]
    return c


# ---------------------------------------------------------------- HTTP client
def test_retry_after_is_honoured_and_rate_halved() -> None:
    calls = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        assert req.headers["host"] == "127.0.0.1:9"
        return httpx.Response(429, headers={"Retry-After": "2"}) if calls["n"] == 1 else httpx.Response(200, text="ok")

    c = client(handler)
    ex = c.get("http://127.0.0.1:9/")
    assert ex.status == 200 and calls["n"] == 2
    assert c.rate.throttle_events == 1 and c.rate.rps < c.rate.max_rps
    assert sum(c.slept) >= 1.9  # type: ignore[attr-defined]


def test_persistent_429_stops_instead_of_pushing() -> None:
    c = client(lambda req: httpx.Response(429))
    with pytest.raises(TargetRateLimited):
        c.get("http://127.0.0.1:9/")
    assert c.request_count == c.max_retries + 1


def test_budget_exhaustion() -> None:
    c = client(lambda req: httpx.Response(200), budget=2)
    c.get("http://127.0.0.1:9/a")
    c.get("http://127.0.0.1:9/b")
    with pytest.raises(BudgetExhausted):
        c.get("http://127.0.0.1:9/c")


def test_cancellation_stops_requests() -> None:
    flag = {"cancel": False}
    c = client(lambda req: httpx.Response(200), cancel=lambda: flag["cancel"])
    c.get("http://127.0.0.1:9/")
    flag["cancel"] = True
    with pytest.raises(AssessmentCancelled):
        c.get("http://127.0.0.1:9/")


def test_out_of_scope_redirect_not_followed_and_credentials_not_forwarded() -> None:
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    c = client(handler)
    ex = c.get("http://127.0.0.1:9/", identity=IdentityMaterial("i", "alice", "bearer", "secret-token"))
    assert len(seen) == 1 and ex.redirects[0].startswith("BLOCKED")
    assert "secret-token" not in json.dumps(ex.to_evidence())


def test_direct_request_to_metadata_or_unlisted_host_refused() -> None:
    c = client(lambda req: httpx.Response(200))
    from redteam.scope.guard import ScopeViolation

    for url in ("http://169.254.169.254/", "http://10.0.0.1:9/", "http://example.org/"):
        with pytest.raises(ScopeViolation):
            c.get(url)
    assert c.request_count == 0


# ---------------------------------------------------------------- sandboxed executor
def test_executor_runs_allowlisted_binary_with_scrubbed_env(monkeypatch) -> None:
    monkeypatch.setenv("RT_SUPER_SECRET", "must-not-leak")
    res = run_sandboxed(["env"], allowed_names=("env",), limits=ResourceLimits(), timeout_s=10,
                        cancel_check=lambda: False)
    assert res.exit_code == 0 and b"must-not-leak" not in res.stdout and b"PATH=" in res.stdout


def test_executor_refuses_unlisted_binary_and_shell_tricks() -> None:
    with pytest.raises(ExecutionError):
        run_sandboxed(["sh", "-c", "id"], allowed_names=("semgrep",), limits=ResourceLimits(), timeout_s=5,
                      cancel_check=lambda: False)
    with pytest.raises(ExecutionError):
        run_sandboxed(["/tmp/evil/semgrep"], allowed_names=("semgrep",), limits=ResourceLimits(), timeout_s=5,
                      cancel_check=lambda: False)  # not installed -> refused, never executed from arbitrary path


def test_executor_timeout_and_cancellation() -> None:
    started = time.monotonic()
    with pytest.raises(ExecutionTimeout):
        run_sandboxed(["sleep", "30"], allowed_names=("sleep",), limits=ResourceLimits(), timeout_s=1,
                      cancel_check=lambda: False)
    assert time.monotonic() - started < 10
    with pytest.raises(AssessmentCancelled):
        run_sandboxed(["sleep", "30"], allowed_names=("sleep",), limits=ResourceLimits(), timeout_s=30,
                      cancel_check=lambda: True)


def test_executor_output_cap() -> None:
    res = run_sandboxed(["seq", "1", "200000"], allowed_names=("seq",), limits=ResourceLimits(), timeout_s=20,
                        cancel_check=lambda: False, max_output_bytes=1000)
    assert len(res.stdout) == 1000 and res.stdout_truncated


# ---------------------------------------------------------------- signed scanner jobs
def _auth_payload(snapshot: ScopeSnapshot) -> dict:
    d = {**snapshot.__dict__, "assets": list(snapshot.assets)}
    d.pop("extra", None)
    return {"scope_snapshot": d, "statement": "stmt", "responsible": "u",
            "signature": sign(snapshot_payload(d, "stmt", "u"), AUTH_SIGNATURE_PURPOSE), "revoked": False}


def _job(**kw):
    from redteam.workers.jobs import build_job

    snap = lab_snapshot()
    args = {"task_id": "t1", "assessment_id": "as1", "tool": "rt-web-config", "category_key": "web.headers", "mode": "passive",
                "asset": dict(snap.assets[0]), "target": "http://127.0.0.1:9/", "params": {},
                "authorization": _auth_payload(snap), "budget": 10,
                "identities": [{"identity_id": "i1", "label": "alice", "auth_type": "bearer", "secret": "alice-secret"}],
                "secrets": {}}
    args.update(kw)
    return build_job(**args)


def test_job_credentials_are_sealed_and_signature_enforced() -> None:
    from redteam.workers.jobs import JobRejected, execute_job

    job = _job()
    assert "alice-secret" not in json.dumps(job)
    forged = json.loads(json.dumps(job))
    forged["body"]["target"] = "http://127.0.0.1:9/admin"
    with pytest.raises(JobRejected):
        execute_job(forged)
    expired = _job()
    expired["body"]["expires_at"] = 0
    with pytest.raises(JobRejected):
        execute_job(expired)


def test_job_rejects_tool_category_mismatch_and_unapproved_intrusive() -> None:
    from redteam.workers.jobs import JobRejected, execute_job

    with pytest.raises(JobRejected):
        execute_job(_job(tool="rt-exposure", category_key="web.headers"))
    with pytest.raises(JobRejected):
        execute_job(_job(tool="rt-session-invalidation", category_key="auth.session_invalidation", mode="intrusive"))


def test_job_blocked_when_category_not_authorized() -> None:
    from redteam.workers.jobs import execute_job

    out = execute_job(_job(tool="rt-web-config", category_key="web.cors", mode="safe_active"))
    assert out["status"] == "blocked"


def test_job_result_never_contains_credentials() -> None:
    from redteam.workers.jobs import execute_job

    def handler(req: httpx.Request) -> httpx.Response:
        # A malicious target echoes the credential back in the body.
        return httpx.Response(200, text=f"echo {req.headers.get('authorization', '')}")

    out = execute_job(_job(tool="rt-web-config", category_key="web.headers"), transport=httpx.MockTransport(handler))
    assert out["status"] in ("succeeded", "partial")
    assert "alice-secret" not in json.dumps(out)


# ---------------------------------------------------------------- tool parsers & health
def test_semgrep_parser() -> None:
    raw = json.dumps({"results": [{"check_id": "python.lang.security.audit.eval", "path": "/repo/app.py",
                                   "start": {"line": 12}, "extra": {"message": "eval on user input",
                                                                    "severity": "ERROR",
                                                                    "metadata": {"cwe": ["CWE-95: Eval Injection"],
                                                                                 "confidence": "HIGH"}}}],
                      "errors": []}).encode()
    findings, _errors = parse_semgrep(raw, "/repo", "a1")
    assert findings[0].endpoint == "app.py:12" and findings[0].cwe == "CWE-95" and findings[0].severity == "high"
    assert findings[0].verification == "suspected"


def test_trivy_parser() -> None:
    raw = json.dumps({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2023-0001", "PkgName": "requests", "InstalledVersion": "2.0.0",
        "FixedVersion": "2.31.0", "Severity": "HIGH", "Title": "x",
        "CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}}],
        "Misconfigurations": [{"ID": "DS002", "Title": "root user", "Severity": "MEDIUM", "Status": "FAIL"}]}]}).encode()
    f = parse_trivy(raw, "a1")
    assert f[0].type_key == "vulnerable_dependency" and "2.31.0" in (f[0].remediation or "")
    assert f[1].type_key == "iac_misconfiguration"


def test_gitleaks_parser_never_keeps_secret_values() -> None:
    raw = json.dumps([{"RuleID": "aws-access-token", "Description": "AWS key", "File": "/repo/config.py",
                       "StartLine": 3, "Secret": "AKIAREALSECRETVALUE1", "Match": "key=AKIAREALSECRETVALUE1",
                       "Commit": "abcdef1234567890"}]).encode()
    f = parse_gitleaks(raw, "/repo", "a1")
    assert "AKIAREALSECRETVALUE1" not in json.dumps([e.data for e in f[0].evidence]) + f[0].description


def test_nuclei_and_zap_parsers() -> None:
    raw = (json.dumps({"template-id": "exposed-panel", "info": {"name": "Panel", "severity": "medium"},
                       "matched-at": "https://app/x", "host": "https://app"}) + "\n").encode()
    assert parse_nuclei(raw, "a1", "web.dast_active")[0].severity == "medium"
    z = parse_zap_alerts([{"alert": "XSS", "riskcode": "3", "confidence": "2", "cweid": "79", "url": "https://app/q",
                           "method": "GET", "pluginId": "40012"}], "a1", "web.dast_active")
    assert z[0].severity == "high" and z[0].cwe == "CWE-79" and z[0].verification == "suspected"


def test_missing_external_tools_report_not_installed() -> None:
    reg = get_registry()
    for name in ("semgrep", "trivy", "gitleaks", "nuclei", "zap"):
        h: HealthStatus = reg.get(name).health_check()
        if not h.available:
            assert h.status in ("not_installed", "error") and h.detail


# ---------------------------------------------------------------- policy engine
def _eval(p: TaskProposal, cats=("web.headers", "web.exposure", "auth.session_invalidation"), identities=1):
    return evaluate(p, guard=ScopeGuard(lab_snapshot()), registry=get_registry(), assessment_categories=list(cats),
                    identity_count=identities, environment="staging", tool_health={})


def test_policy_blocks_out_of_scope_and_unselected() -> None:
    ok = _eval(TaskProposal("web", "rt-web-config", "web.headers", "a1", "http://127.0.0.1:9/"))
    assert ok.allowed and not ok.requires_approval
    assert not _eval(TaskProposal("web", "rt-web-config", "web.headers", "a1", "http://169.254.169.254/")).allowed
    assert not _eval(TaskProposal("web", "rt-web-config", "web.headers", "a1", "http://127.0.0.1:9/"),
                     cats=("web.exposure",)).allowed
    assert not _eval(TaskProposal("web", "bash", "web.headers", "a1", "http://127.0.0.1:9/")).allowed
    assert not _eval(TaskProposal("web", "rt-web-config", "web.headers", "other-asset", "http://127.0.0.1:9/")).allowed


def test_policy_requires_approval_for_intrusive_and_checks_canary_urls() -> None:
    d = _eval(TaskProposal("authn", "rt-session-invalidation", "auth.session_invalidation", "a1",
                           "http://127.0.0.1:9/", {"protected_url": "http://127.0.0.1:9/account",
                                                   "logout_url": "http://127.0.0.1:9/logout"}))
    assert d.allowed and d.requires_approval
    bad = _eval(TaskProposal("authn", "rt-session-invalidation", "auth.session_invalidation", "a1",
                             "http://127.0.0.1:9/", {"protected_url": "http://evil.example/",
                                                     "logout_url": "http://127.0.0.1:9/logout"}))
    assert not bad.allowed


# ---------------------------------------------------------------- database configuration audit
def test_database_audit_reads_catalog_only(is_postgres) -> None:
    if not is_postgres:
        pytest.skip("needs a PostgreSQL target")
    import psycopg

    from redteam.config import get_settings
    from redteam.integrations.base import ToolContext, ToolRequest
    from redteam.integrations.native.database_audit import DatabaseAuditEngine
    from redteam.policy.catalog import Mode

    url = get_settings().database_url.replace("postgresql+psycopg://", "postgresql://")
    parts = httpx.URL(url)
    dsn = f"postgresql://{parts.username}:{parts.password}@127.0.0.1:{parts.port or 5432}{parts.path}"
    schema = "rt_synthetic_target"
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
        conn.execute(f"CREATE SCHEMA {schema}")
        conn.execute(f"CREATE TABLE {schema}.invoices (id int, tenant_id int, customer text)")
        conn.execute(f"INSERT INTO {schema}.invoices VALUES (1, 7, 'SYNTHETIC-CUSTOMER-ROW-DO-NOT-READ')")
        conn.execute(f"CREATE TABLE {schema}.secured (id int, tenant_id int)")
        conn.execute(f"ALTER TABLE {schema}.secured ENABLE ROW LEVEL SECURITY")
        conn.execute(f"GRANT SELECT ON {schema}.invoices TO PUBLIC")
    try:
        port = parts.port or 5432
        snap = lab_snapshot(assets=({"id": "db1", "type": "database", "identifier": f"127.0.0.1:{port}",
                                     "name": "synthetic db", "criticality": "high", "attributes": {}},),
                            allowed_ports=(port,), allowed_categories=("db.config_audit",))
        guard = ScopeGuard(snap)
        ctx = ToolContext(guard=guard, budget=RequestBudget(10), rate=RateController(5, 1), cancel_check=lambda: False,
                          secrets={"dsn": dsn})
        req = ToolRequest(task_id="t", assessment_id="a", tool="rt-db-audit", category="db.config_audit",
                          mode=Mode.passive, asset=dict(snap.assets[0]), target=f"127.0.0.1:{port}",
                          params={"schemas": [schema]})
        res = DatabaseAuditEngine().run(req, ctx)
        assert res.status == "succeeded", res.error
        by_type = {f.type_key: f for f in res.findings}
        assert f"{schema}.invoices" in by_type["db_rls_disabled"].description
        assert f"{schema}.secured" not in by_type["db_rls_disabled"].description
        assert "SELECT" in by_type["db_excessive_grants"].description
        dumped = json.dumps([f.__dict__ for f in res.findings], default=str) + json.dumps(res.stats)
        assert "SYNTHETIC-CUSTOMER-ROW" not in dumped  # never selects from user tables
        assert f":{parts.password}@" not in dumped and dsn not in dumped  # endpoint recorded without credentials

        # The same DSN pointing outside the authorized scope is refused before any connection is made.
        ctx.secrets["dsn"] = dsn.replace("127.0.0.1", "10.20.30.40")
        assert DatabaseAuditEngine().run(req, ctx).status == "blocked"
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def test_scanner_plane_runs_jobs_without_database_or_master_key(monkeypatch) -> None:
    """Scanner workers get no DB credentials and no master key; a job must still execute end to end."""
    from redteam.config import get_settings
    from redteam.db import base
    from redteam.workers.jobs import execute_job

    def no_db(*_a, **_k):
        raise AssertionError("scanner plane touched the database")

    job = _job(tool="rt-web-config", category_key="web.headers")
    monkeypatch.setattr(base, "get_engine", no_db)
    monkeypatch.setattr(base, "session_factory", no_db)
    monkeypatch.setattr(type(get_settings()), "master_key_bytes", property(no_db))
    out = execute_job(job, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="ok")))
    assert out["status"] in ("succeeded", "partial"), out
