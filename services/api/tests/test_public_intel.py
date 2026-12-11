"""rt-public-intel engine against the local lab: indicators are recorded without retrieving sensitive content.

No public service is contacted: certificate-transparency and OSV calls go to an injected transport and DNS to an
injected resolver. Target traffic goes to the local lab only."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import dns.resolver
import httpx
import pytest

from redteam.integrations.base import ToolContext, ToolRequest
from redteam.integrations.native import public_intel
from redteam.integrations.native.discovery import parse_robots, robots_blocked
from redteam.integrations.native.public_intel import PublicIntelEngine, registered_domain
from redteam.net.control import RateController, RequestBudget
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeGuard, ScopeSnapshot

CATEGORIES = ("public.dns", "public.tls", "public.ct", "public.js_assets", "public.exposure_indicators",
              "intel.advisories")


def snapshot(host: str, port: int, excluded_paths: tuple[str, ...] = ()) -> ScopeSnapshot:
    now = datetime.now(UTC)
    return ScopeSnapshot(
        authorization_id=None, org_id="o", project_id="p", environment="development",
        assets=({"id": "a1", "type": "web_application", "identifier": f"http://{host}:{port}", "name": "lab",
                 "criticality": "medium", "attributes": {}},),
        allowed_hosts=(host,), allowed_ports=(port,), allowed_path_prefixes=("/",), excluded_paths=excluded_paths,
        allowed_categories=CATEGORIES, max_requests_per_second=50, max_concurrency=1, max_requests_total=100,
        allow_private_network=True, private_cidrs=("127.0.0.1/32",),
        valid_from=(now - timedelta(minutes=5)).isoformat(), expires_at=(now + timedelta(hours=1)).isoformat(),
        assessment_mode="external_black_box")


def run(category: str, target: str, host: str = "127.0.0.1", port: int = 80, excluded_paths: tuple[str, ...] = (),
        **params):
    snap = snapshot(host, port, excluded_paths)
    ctx = ToolContext(guard=ScopeGuard(snap), budget=RequestBudget(100), rate=RateController(50, 1),
                      cancel_check=lambda: False)
    req = ToolRequest(task_id="t", assessment_id="a", tool="rt-public-intel", category=category, mode=Mode.passive,
                      asset=dict(snap.assets[0]), target=target, params=params)
    return PublicIntelEngine().run(req, ctx)


def dump(result) -> str:
    return json.dumps({"f": [f.__dict__ for f in result.findings], "s": [s.__dict__ for s in result.surface],
                       "n": result.notes}, default=lambda o: getattr(o, "__dict__", str(o)))


@pytest.fixture(autouse=True)
def no_public_services(monkeypatch):
    def refuse(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected third-party request {request.url}")

    monkeypatch.setattr(public_intel, "INTEL_TRANSPORT", httpx.MockTransport(refuse))
    monkeypatch.setattr(public_intel, "DNS_RESOLVER", None)


def test_exposure_indicators_never_request_robots_paths_and_only_head_linked_resources(lab) -> None:
    res = run("public.exposure_indicators", lab.url, port=lab.port, pages=[lab.url + "/", lab.url + "/docs",
                                                                              lab.url + "/about"])
    advertised = {f.evidence[0].data["path"] for f in res.findings if f.type_key == "sensitive_path_advertised"}
    assert advertised == {"/internal/", "/backup/db.sql", "/admin/"}
    for path in ("/backup/db.sql", "/internal/", "/admin/", "/internal/admin-panel", "/.env", "/.git/HEAD"):
        assert not any(r.split(" ", 1)[1].startswith(path) for r in lab.requests), (path, lab.requests)
    linked = [f for f in res.findings if f.type_key == "sensitive_resource_linked"]
    assert len(linked) == 1
    meta = linked[0].evidence[0].data
    assert meta["method"] == "HEAD" and meta["content_retrieved"] is False
    assert meta["content_type"] == "application/zip" and meta["status"] == 200
    assert "HEAD /downloads/notes-backup.zip" in lab.requests
    assert "GET /downloads/notes-backup.zip" not in lab.requests
    assert all(f.verification == "suspected" and f.exposure_class == "suspected_exposure" for f in res.findings)
    assert "SYNTHETIC-LAB-ARCHIVE" not in dump(res)
    assert any("disallowed by robots.txt; not requested" in n for n in res.notes)  # /internal/admin-panel link


def test_scope_excluded_linked_resource_is_recorded_without_any_request(lab) -> None:
    from redteam.services.assessments import BLACK_BOX_EXCLUDED_PATHS

    res = run("public.exposure_indicators", lab.url, port=lab.port, excluded_paths=BLACK_BOX_EXCLUDED_PATHS,
              pages=[lab.url + "/", lab.url + "/docs", lab.url + "/about"])
    for path in ("/downloads/notes-backup.zip", "/backup/db.sql", "/.env", "/.git", "/internal", "/admin"):
        assert not any(r.split(" ", 1)[1].startswith(path) for r in lab.requests), (path, lab.requests)
    linked = {f.endpoint: f for f in res.findings if f.type_key == "sensitive_resource_linked"}
    zipf = linked[lab.url + "/downloads/notes-backup.zip"]
    assert zipf.verification == "suspected" and zipf.exposure_class == "suspected_exposure"
    assert zipf.evidence[0].data == {"source": "link", "linked_from": lab.url + "/docs",
                                     "url": lab.url + "/downloads/notes-backup.zip", "requested": False,
                                     "content_retrieved": False, "reason": "excluded by assessment scope"}
    assert {f.evidence[0].data["path"] for f in res.findings if f.type_key == "sensitive_path_advertised"} == {
        "/internal/", "/backup/db.sql", "/admin/"}
    assert "SYNTHETIC-LAB-ARCHIVE" not in dump(res)


def test_public_js_reports_credential_pattern_without_value(lab) -> None:
    res = run("public.js_assets", lab.url, port=lab.port)
    cred = [f for f in res.findings if f.type_key == "credential_pattern_public_js"]
    assert len(cred) == 1
    assert cred[0].verification == "suspected" and cred[0].exposure_class == "suspected_exposure"
    assert cred[0].evidence[0].data["line"] == 2 and cred[0].evidence[0].data["value_stored"] is False
    text = dump(res)
    assert "AKIALABFAKEEXAMPLE00" not in text and "AKIALAB" not in text
    smap = [f for f in res.findings if f.type_key == "source_map_public"]
    assert smap and smap[0].evidence[0].data["requested"] is False
    assert ("component", "jquery 1.12.4") in {(s.kind, s.location) for s in res.surface}
    assert ("js_endpoint", "/api/notes/100") in {(s.kind, s.location) for s in res.surface}
    # Only the page and the script were fetched: no source map, no discovered endpoint.
    assert set(lab.requests) == {"GET /", "GET /static/app.js"}


def test_advisories_correlate_fingerprinted_versions_with_osv(lab, monkeypatch) -> None:
    sent: list[dict] = []

    def osv(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.osv.dev" and request.url.path == "/v1/querybatch"
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-rmxg-73gg-4p98"},
                                                                {"id": "GHSA-gxr4-xjj5-5px2"}]}]})

    monkeypatch.setattr(public_intel, "INTEL_TRANSPORT", httpx.MockTransport(osv))
    res = run("intel.advisories", lab.url, port=lab.port)
    assert sent == [{"queries": [{"package": {"name": "jquery", "ecosystem": "npm"}, "version": "1.12.4"}]}]
    (f,) = [f for f in res.findings if f.type_key == "component_known_advisories"]
    assert f.verification == "suspected" and f.component == "jquery 1.12.4"
    assert f.evidence[0].data["advisories"] == ["GHSA-rmxg-73gg-4p98", "GHSA-gxr4-xjj5-5px2"]
    assert "unverified" in f.description


def test_advisories_report_lookup_failure_instead_of_inventing_results(lab, monkeypatch) -> None:
    monkeypatch.setattr(public_intel, "INTEL_TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(503)))
    res = run("intel.advisories", lab.url, port=lab.port)
    assert not res.findings
    assert any("OSV lookup failed" in c for c in res.checks_not_run)


def test_certificate_transparency_records_hostnames_without_scanning_them(monkeypatch) -> None:
    def crt(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "crt.sh"
        return httpx.Response(200, json=[{"name_value": "shop.example.com\n*.api.example.com"},
                                         {"name_value": "vpn.example.com"}, {"name_value": "evil.example.net"}])

    monkeypatch.setattr(public_intel, "INTEL_TRANSPORT", httpx.MockTransport(crt))
    res = run("public.ct", "https://shop.example.com", host="shop.example.com", port=443)
    subs = {s.location: s.details for s in res.surface if s.kind == "subdomain"}
    assert set(subs) == {"shop.example.com", "api.example.com", "vpn.example.com"}  # unrelated domain dropped
    assert all(d["scanned"] is False for d in subs.values())
    assert subs["shop.example.com"]["in_scope"] is True and subs["vpn.example.com"]["in_scope"] is False


def test_ct_and_dns_skip_ip_targets(lab) -> None:
    for cat in ("public.ct", "public.dns"):
        res = run(cat, lab.url, port=lab.port)
        assert res.checks_not_run and not res.findings and not lab.requests


class FakeResolver:
    def __init__(self, records: dict[tuple[str, str], list[str]]):
        self.records = records

    def resolve(self, name: str, rtype: str):
        if (name, rtype) not in self.records:
            raise dns.resolver.NoAnswer()
        return [type("R", (), {"to_text": lambda self, v=v: v})() for v in self.records[(name, rtype)]]


def test_dns_email_authentication_findings(monkeypatch) -> None:
    monkeypatch.setattr(public_intel, "DNS_RESOLVER", FakeResolver({
        ("www.example.com", "A"): ["93.184.215.14"],
        ("example.com", "MX"): ["10 mail.example.com."],
        ("example.com", "TXT"): ['"google-site-verification=abc"'],
        ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=none; rua=mailto:d@example.com"'],
    }))
    res = run("public.dns", "https://www.example.com", host="www.example.com", port=443)
    assert {f.type_key for f in res.findings} == {"dns_missing_spf", "dns_dmarc_not_enforced", "dns_missing_caa"}
    assert all(f.verification == "validated" for f in res.findings)


def test_plain_http_target_reported_without_probing_out_of_scope_ports(lab) -> None:
    res = run("public.tls", lab.url, port=lab.port)
    (f,) = res.findings
    assert f.type_key == "tls_not_offered" and "outside the approved scope" in f.description
    assert not lab.requests


def test_robots_helpers() -> None:
    rules, delay = parse_robots("User-agent: other\nDisallow: /\n\nUser-agent: *\nDisallow: /backup/\n"
                                "Disallow: /*.sql$\nCrawl-delay: 2\n")
    assert "/backup/" in rules and "/" not in rules and delay == 2
    assert robots_blocked("/backup/db.sql", rules) and not robots_blocked("/docs", rules)
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("www.example.com") == "example.com"
