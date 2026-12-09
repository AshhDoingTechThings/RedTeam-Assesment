"""SSRF guard, scope enforcement, redaction, crypto/vault, CVSS and audit-chain integrity."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.exceptions import InvalidTag

from redteam.knowledge.cvss import base_score, severity_for
from redteam.net.guard import BlockedDestination, check_ip, resolve_and_check
from redteam.scope.guard import (
    AUTH_SIGNATURE_PURPOSE,
    ScopeGuard,
    ScopeSnapshot,
    ScopeViolation,
    guard_from_record,
    snapshot_payload,
)
from redteam.security.crypto import decrypt, encrypt, sign
from redteam.security.redaction import redact_headers, redact_obj, redact_text


# ---------------------------------------------------------------- SSRF / network guard
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1",
                                "::ffff:169.254.169.254", "224.0.0.1", "fd00:ec2::254"])
def test_internal_addresses_blocked(ip: str) -> None:
    with pytest.raises(BlockedDestination):
        check_ip(ip)


def test_public_address_allowed() -> None:
    check_ip("93.184.216.34")
    check_ip("2606:4700:4700::1111")


def test_private_allowed_only_with_explicit_cidr() -> None:
    check_ip("10.0.0.5", ["10.0.0.0/24"])
    with pytest.raises(BlockedDestination):
        check_ip("10.0.1.5", ["10.0.0.0/24"])


def test_metadata_blocked_even_with_cidr() -> None:
    with pytest.raises(BlockedDestination):
        check_ip("169.254.169.254", ["169.254.0.0/16"])
    with pytest.raises(BlockedDestination):
        resolve_and_check("metadata.google.internal", ["0.0.0.0/0"])


def test_localhost_name_resolves_to_loopback_and_is_blocked() -> None:
    with pytest.raises(BlockedDestination):
        resolve_and_check("localhost")
    assert resolve_and_check("localhost", ["127.0.0.0/8"]).pinned == "127.0.0.1"


# ---------------------------------------------------------------- scope guard
def snap(**kw) -> ScopeSnapshot:
    now = datetime.now(UTC)
    base = {"authorization_id": "a", "org_id": "o", "project_id": "p", "environment": "staging",
                "assets": ({"id": "asset1", "type": "web_application", "identifier": "https://app.example.com"},),
                "allowed_hosts": ("app.example.com", "*.api.example.com"), "allowed_ports": (),
                "allowed_path_prefixes": ("/",), "excluded_paths": ("/admin", "/logout*"),
                "allowed_categories": ("web.headers",), "max_requests_per_second": 2, "max_concurrency": 1,
                "max_requests_total": 100, "allow_private_network": False, "private_cidrs": (),
                "valid_from": (now - timedelta(hours=1)).isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()}
    base.update(kw)
    return ScopeSnapshot(**base)


def test_scope_host_and_wildcard() -> None:
    g = ScopeGuard(snap())
    g.check_url("https://app.example.com/x", resolve=False)
    g.check_url("https://v1.api.example.com/", resolve=False)
    for bad in ("https://evil.com/", "https://app.example.com.evil.com/", "https://api.example.com/",
                "https://xapp.example.com/"):
        with pytest.raises(ScopeViolation):
            g.check_url(bad, resolve=False)


def test_scope_scheme_port_credentials_paths() -> None:
    g = ScopeGuard(snap(allowed_path_prefixes=("/api",)))
    g.check_url("https://app.example.com/api/users", resolve=False)
    for bad in ("ftp://app.example.com/api", "https://app.example.com:8443/api", "https://u:p@app.example.com/api",
                "https://app.example.com/apiary", "https://app.example.com/api/../admin",
                "file:///etc/passwd", "gopher://app.example.com/"):
        with pytest.raises(ScopeViolation):
            g.check_url(bad, resolve=False)


def test_scope_exclusions() -> None:
    g = ScopeGuard(snap())
    with pytest.raises(ScopeViolation):
        g.check_url("https://app.example.com/admin/users", resolve=False)
    with pytest.raises(ScopeViolation):
        g.check_url("https://app.example.com/logout-all", resolve=False)
    g.check_url("https://app.example.com/administrator-guide", resolve=False)


def test_scope_time_window_revocation_category() -> None:
    now = datetime.now(UTC)
    with pytest.raises(ScopeViolation):
        ScopeGuard(snap(expires_at=(now - timedelta(seconds=1)).isoformat())).check_active()
    with pytest.raises(ScopeViolation):
        ScopeGuard(snap(), revoked=True).check_active()
    with pytest.raises(ScopeViolation):
        ScopeGuard(snap()).check_category("web.dast_active")


def test_scope_dns_check_blocks_private_resolution() -> None:
    g = ScopeGuard(snap(allowed_hosts=("127.0.0.1",)))
    with pytest.raises(ScopeViolation):
        g.check_url("http://127.0.0.1/")
    g2 = ScopeGuard(snap(allowed_hosts=("127.0.0.1",), allow_private_network=True, private_cidrs=("127.0.0.1/32",)))
    assert g2.check_url("http://127.0.0.1/").pinned == "127.0.0.1"


def test_tampered_authorization_snapshot_rejected() -> None:
    s = snap()
    d = {**s.__dict__, "assets": list(s.assets)}
    sig = sign(snapshot_payload(d, "statement", "user"), AUTH_SIGNATURE_PURPOSE)
    guard_from_record(d, "statement", "user", sig)
    widened = {**d, "allowed_hosts": [*d["allowed_hosts"], "evil.com"]}
    with pytest.raises(ScopeViolation):
        guard_from_record(widened, "statement", "user", sig)


# ---------------------------------------------------------------- redaction
def test_redaction_masks_secrets_but_keeps_markers() -> None:
    text = ("Authorization: Bearer abc.def-ghi password=hunter2 AKIAABCDEFGHIJKLMNOP "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
            "postgres://lab:pw@db/x jane@example.com RTCANARY-abc123")
    out = redact_text(text, keep=("RTCANARY-abc123",))
    for leaked in ("abc.def-ghi", "hunter2", "AKIAABCDEFGHIJKLMNOP", "dozjgNry", ":pw@", "jane@example.com"):
        assert leaked not in out
    assert "RTCANARY-abc123" in out


def test_header_and_object_redaction() -> None:
    h = redact_headers({"Authorization": "Bearer x", "Cookie": "s=1", "Set-Cookie": "sid=abc; Path=/; HttpOnly",
                        "Content-Type": "text/html"})
    assert h["Authorization"] == "[REDACTED]" and h["Cookie"] == "[REDACTED]"
    assert h["Set-Cookie"].startswith("sid=[REDACTED];") and "HttpOnly" in h["Set-Cookie"]
    o = redact_obj({"password_hash": "$2b$...", "access_token": "t", "authorization_id": "keep-me", "nested": {
        "api_key": "k"}})
    assert o["password_hash"] == "[REDACTED]" and o["access_token"] == "[REDACTED]"
    assert o["authorization_id"] == "keep-me" and o["nested"]["api_key"] == "[REDACTED]"


# ---------------------------------------------------------------- crypto & vault
def test_envelope_encryption_binds_aad() -> None:
    blob = encrypt(b"secret", purpose="x", aad=b"org-1")
    assert decrypt(blob, purpose="x", aad=b"org-1") == b"secret"
    with pytest.raises(InvalidTag):
        decrypt(blob, purpose="x", aad=b"org-2")
    with pytest.raises(InvalidTag):
        decrypt(blob, purpose="y", aad=b"org-1")


def test_vault_release_rules(db) -> None:
    from redteam.db.models import Organization
    from redteam.security.vault import SecretUnavailable, release_secret, revoke_secret, store_secret

    o1, o2 = Organization(name="A", slug=f"a-{uuid.uuid4().hex[:6]}"), Organization(name="B", slug=f"b-{uuid.uuid4().hex[:6]}")
    db.add_all([o1, o2])
    db.flush()
    ref = store_secret(db, org_id=o1.id, kind="bearer", value="tok-123", created_by=None)
    assert b"tok-123" not in ref.ciphertext
    assert release_secret(db, ref.id, o1.id) == "tok-123"
    with pytest.raises(SecretUnavailable):
        release_secret(db, ref.id, o2.id)
    expired = store_secret(db, org_id=o1.id, kind="bearer", value="old", created_by=None,
                           expires_at=datetime.now(UTC) - timedelta(minutes=1))
    with pytest.raises(SecretUnavailable):
        release_secret(db, expired.id, o1.id)
    revoke_secret(db, ref.id, o1.id)
    with pytest.raises(SecretUnavailable):
        release_secret(db, ref.id, o1.id)


# ---------------------------------------------------------------- CVSS
@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss_v31(vector: str, score: float) -> None:
    assert base_score(vector) == score


def test_severity_bands() -> None:
    assert [severity_for(s) for s in (0, 3.9, 4.0, 7.0, 9.0)] == ["info", "low", "medium", "high", "critical"]


# ---------------------------------------------------------------- audit chain
def test_audit_chain_verifies_and_detects_tampering(db, is_postgres) -> None:
    from sqlalchemy import text

    from redteam.audit.log import record, verify_chain
    from redteam.db.models import AuditLog, Organization

    org = Organization(name="A", slug=f"a-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()
    for i in range(5):
        record(db, org_id=org.id, actor_type="user", actor_id="u", action=f"test.{i}", details={"i": i,
                                                                                               "token": "secret"})
    db.commit()
    assert verify_chain(db, org.id) == {"valid": True, "entries": 5, "head": verify_chain(db, org.id)["head"]}
    row = db.query(AuditLog).filter_by(org_id=org.id, seq=3).one()
    assert row.details["token"] == "[REDACTED]"
    if is_postgres:
        with pytest.raises(Exception, match="append-only"):
            db.execute(text("UPDATE audit_logs SET action='forged' WHERE id=:i"), {"i": row.id})
            db.flush()
        db.rollback()
        # Simulate an attacker with table-owner access who disables the trigger: the hash chain still exposes it.
        db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_append_only"))
        db.execute(text("UPDATE audit_logs SET action='forged' WHERE id=:i"), {"i": row.id})
        db.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_append_only"))
    else:
        db.execute(text("UPDATE audit_logs SET action='forged' WHERE id=:i"), {"i": row.id})
    db.commit()
    db.expire_all()
    result = verify_chain(db, org.id)
    assert result["valid"] is False and result["first_invalid_seq"] == 3


def test_client_ip_ignores_spoofed_forwarded_for_unless_peer_is_trusted(monkeypatch) -> None:
    from types import SimpleNamespace

    from redteam.api.deps import client_ip
    from redteam.config import get_settings

    def req(peer: str, xff: str) -> SimpleNamespace:
        return SimpleNamespace(client=SimpleNamespace(host=peer), headers={"x-forwarded-for": xff})

    s = get_settings()
    monkeypatch.setattr(s, "trusted_proxy_cidrs", [])
    assert client_ip(req("203.0.113.9", "1.2.3.4")) == "203.0.113.9"  # no trusted proxies: header ignored
    monkeypatch.setattr(s, "trusted_proxy_cidrs", ["172.18.0.0/16"])
    assert client_ip(req("203.0.113.9", "1.2.3.4")) == "203.0.113.9"  # untrusted peer cannot claim an address
    # Through the portal proxy: the attacker-supplied left-most value is skipped, the proxy-observed one is used.
    assert client_ip(req("172.18.0.5", "6.6.6.6, 198.51.100.7")) == "198.51.100.7"
    assert client_ip(req("172.18.0.5", "")) == "172.18.0.5"
