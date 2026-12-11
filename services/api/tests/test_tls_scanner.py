"""testssl.sh adapter: JSON parsing, severity/id mapping, and honest degradation when the binary is absent."""
from __future__ import annotations

from redteam.integrations.external.tls_scanner import TestSSLAdapter, parse_testssl
from redteam.integrations.registry import get_registry
from redteam.knowledge.catalog import TYPES

SAMPLE = b"""[
  {"id":"SSLv3","severity":"HIGH","finding":"offered (NOT ok)"},
  {"id":"TLS1_3","severity":"OK","finding":"offered"},
  {"id":"heartbleed","severity":"CRITICAL","finding":"VULNERABLE","cve":"CVE-2014-0160","cwe":"CWE-119"},
  {"id":"ROBOT","severity":"HIGH","finding":"VULNERABLE","cve":"CVE-2017-13099"},
  {"id":"cert_notAfter","severity":"MEDIUM","finding":"expires < 60 days"},
  {"id":"cert_commonName","severity":"HIGH","finding":"No match for other.example"},
  {"id":"cipherlist_3DES_IDEA","severity":"LOW","finding":"SWEET32 candidate"},
  {"id":"scanTime","severity":"INFO","finding":"42"}
]"""


def test_parse_maps_ids_and_severities_and_skips_non_findings() -> None:
    fs = {f.evidence[0].data["id"]: f for f in parse_testssl(SAMPLE, "a1", "public.tls", endpoint="ex.com:443")}
    assert "TLS1_3" not in fs and "scanTime" not in fs  # OK / INFO are not findings
    assert fs["SSLv3"].type_key == "tls_legacy_protocol" and fs["SSLv3"].severity == "high"
    assert fs["heartbleed"].type_key == "tls_known_vulnerability" and fs["heartbleed"].severity == "critical"
    assert fs["heartbleed"].references == ["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"]
    assert fs["heartbleed"].cwe == "CWE-119"
    assert fs["ROBOT"].type_key == "tls_known_vulnerability"
    assert fs["cert_notAfter"].type_key == "tls_certificate_expiring"
    assert fs["cert_commonName"].type_key == "tls_hostname_mismatch"
    assert fs["cipherlist_3DES_IDEA"].type_key == "tls_configuration_weakness" and fs["cipherlist_3DES_IDEA"].severity == "low"
    assert all(f.verification == "validated" and f.dedupe_scope == "origin" for f in fs.values())
    assert all(f.type_key in TYPES for f in fs.values())


def test_parse_tolerates_garbage() -> None:
    assert parse_testssl(b"not json", "a1", "public.tls", endpoint="x:443") == []
    assert parse_testssl(b"", "a1", "public.tls", endpoint="x:443") == []


def test_registered_and_degrades_without_binary() -> None:
    adapter = get_registry().get("testssl")
    assert isinstance(adapter, TestSSLAdapter)
    assert adapter.metadata.categories == ("public.tls",)
    h = adapter.health_check()
    # The binary is not expected in the dev/test environment: the adapter must say so, never fabricate a version.
    if not h.available:
        assert h.status == "not_installed" and "testssl" in h.detail.lower()
