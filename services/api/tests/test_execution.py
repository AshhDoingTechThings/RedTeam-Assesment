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
