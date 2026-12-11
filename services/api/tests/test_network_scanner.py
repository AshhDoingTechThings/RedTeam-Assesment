"""Nmap adapter: XML parsing, sensitive-service detection, and scope-pinned port selection."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from redteam.integrations.base import ToolContext, ToolRequest
from redteam.integrations.external.network_scanner import NmapAdapter, parse_nmap_xml
from redteam.integrations.registry import get_registry
from redteam.knowledge.catalog import TYPES
from redteam.net.control import RateController, RequestBudget
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeGuard, ScopeSnapshot

XML = b"""<?xml version="1.0"?><nmaprun><host>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.25"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="8.0"/></port>
<port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
</ports></host></nmaprun>"""


def test_parse_marks_open_services_and_flags_sensitive_ones() -> None:
    res = parse_nmap_xml(XML, "a1", "infra.network", host="lab.local")
    services = {s.location: s.details for s in res.surface if s.kind == "network_service"}
    assert set(services) == {"lab.local:80", "lab.local:23", "lab.local:3306"}  # closed port excluded
    assert services["lab.local:80"]["service"] == "http"
    flagged = {f.endpoint: f for f in res.findings if f.type_key == "exposed_sensitive_service"}
    assert set(flagged) == {"lab.local:23", "lab.local:3306"}  # http is not sensitive
    assert all(f.verification == "validated" for f in flagged.values())
    assert "exposed_sensitive_service" in TYPES
    assert res.stats["open_ports"] == 3


def test_parse_handles_no_open_ports_and_garbage() -> None:
    empty = parse_nmap_xml(b"<nmaprun><host><ports/></host></nmaprun>", "a1", "infra.network", host="h")
    assert not empty.findings and empty.checks_passed
    assert parse_nmap_xml(b"not xml", "a1", "infra.network", host="h").status == "failed"


def _snapshot(allowed_ports: tuple[int, ...]) -> ScopeSnapshot:
    now = datetime.now(UTC)
    return ScopeSnapshot(
        authorization_id="auth-1", org_id="o", project_id="p", environment="staging",
        assets=({"id": "a1", "type": "web_application", "identifier": "http://127.0.0.1:8080", "name": "lab",
                 "criticality": "high", "attributes": {}},),
        allowed_hosts=("127.0.0.1",), allowed_ports=allowed_ports, allowed_path_prefixes=("/",), excluded_paths=(),
        allowed_categories=("infra.network",), max_requests_per_second=50, max_concurrency=1,
        max_requests_total=100, allow_private_network=True, private_cidrs=("127.0.0.1/32",),
        valid_from=(now - timedelta(minutes=5)).isoformat(), expires_at=(now + timedelta(hours=1)).isoformat(),
        assessment_mode="authorized_full")


def test_only_authorized_ports_are_selected() -> None:
    guard = ScopeGuard(_snapshot((8080, 8443)))
    ctx = ToolContext(guard=guard, budget=RequestBudget(10), rate=RateController(50, 1), cancel_check=lambda: False)
    assert NmapAdapter()._ports(ctx, 8080) == [8080, 8443]
    # With no declared ports, fall back to only the target's own port - never a broad default range.
    guard2 = ScopeGuard(_snapshot(()))
    ctx2 = ToolContext(guard=guard2, budget=RequestBudget(10), rate=RateController(50, 1), cancel_check=lambda: False)
    assert NmapAdapter()._ports(ctx2, 8080) == [8080]


def test_scan_blocks_when_no_port_is_in_scope() -> None:
    guard = ScopeGuard(_snapshot((22,)))  # 22 is not an allowed port in the snapshot's allowed_ports? it is here
    ctx = ToolContext(guard=guard, budget=RequestBudget(10), rate=RateController(50, 1), cancel_check=lambda: False)
    req = ToolRequest(task_id="t", assessment_id="a", tool="nmap", category="infra.network", mode=Mode.safe_active,
                      asset={"id": "a1", "identifier": "http://10.99.99.99:9/"}, target="http://10.99.99.99:9/")
    # The host 10.99.99.99 is outside allowed_hosts (127.0.0.1), so every port is refused by the guard.
    res = NmapAdapter().scan(req, ctx)
    assert res.status == "blocked"


def test_registered_and_degrades_without_binary() -> None:
    a = get_registry().get("nmap")
    assert isinstance(a, NmapAdapter) and a.metadata.categories == ("infra.network",)
    assert a.metadata.modes == (Mode.safe_active,)
    h = a.health_check()
    if not h.available:
        assert h.status == "not_installed"
