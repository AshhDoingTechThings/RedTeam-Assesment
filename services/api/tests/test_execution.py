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
