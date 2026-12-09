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
