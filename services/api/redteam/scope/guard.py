"""Scope enforcement. A ScopeGuard is built only from a signed authorization snapshot and is consulted for
every URL, redirect hop, host connection and task. It cannot be widened at runtime."""
from __future__ import annotations

import fnmatch
import posixpath
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from redteam.config import get_settings
from redteam.net.guard import BlockedDestination, ResolvedTarget, resolve_and_check
from redteam.security.crypto import canonical_json, verify_signature

AUTH_SIGNATURE_PURPOSE = "authorization-record"
# Server-synthesized passive scope of an External Black Box assessment. A different HMAC purpose means a Black Box
# context can never be presented as (or verified as) an owner authorization record, and vice versa.
BLACK_BOX_SIGNATURE_PURPOSE = "black-box-scope-context"
BLACK_BOX = "external_black_box"


class ScopeViolation(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ScopeSnapshot:
    authorization_id: str
    org_id: str
    project_id: str
    environment: str
    assets: tuple[dict[str, Any], ...]
    allowed_hosts: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    allowed_path_prefixes: tuple[str, ...]
    excluded_paths: tuple[str, ...]
    allowed_categories: tuple[str, ...]
    max_requests_per_second: float
    max_concurrency: int
    max_requests_total: int
    allow_private_network: bool
    private_cidrs: tuple[str, ...]
    valid_from: str
    expires_at: str
    extra: dict[str, Any] = field(default_factory=dict)
    assessment_mode: str = "authorized_full"  # bound into the signed snapshot; absent in pre-mode records

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ScopeSnapshot:
        return cls(
            authorization_id=str(d["authorization_id"]),
            org_id=str(d["org_id"]),
            project_id=str(d["project_id"]),
            environment=d.get("environment", "staging"),
            assets=tuple(d.get("assets", [])),
            allowed_hosts=tuple(h.lower() for h in d.get("allowed_hosts", [])),
            allowed_ports=tuple(int(p) for p in d.get("allowed_ports", [])),
            allowed_path_prefixes=tuple(d.get("allowed_path_prefixes", []) or ["/"]),
            excluded_paths=tuple(d.get("excluded_paths", [])),
            allowed_categories=tuple(d.get("allowed_categories", [])),
            max_requests_per_second=float(d.get("max_requests_per_second", 2.0)),
            max_concurrency=int(d.get("max_concurrency", 2)),
            max_requests_total=int(d.get("max_requests_total", 2000)),
            allow_private_network=bool(d.get("allow_private_network", False)),
            private_cidrs=tuple(d.get("private_cidrs", [])),
            valid_from=str(d["valid_from"]),
            expires_at=str(d["expires_at"]),
            assessment_mode=str(d.get("assessment_mode") or "authorized_full"),
        )


def _parse_dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def host_matches(host: str, pattern: str) -> bool:
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base) and host != base
    return host == pattern


def normalize_path(path: str) -> str:
    if not path:
        return "/"
    norm = posixpath.normpath(path)
    if path.endswith("/") and not norm.endswith("/"):
        norm += "/"
    return norm if norm.startswith("/") else "/" + norm


def path_under(path: str, prefix: str) -> bool:
    prefix = normalize_path(prefix).rstrip("/")
    if prefix == "":
        return True
    return path == prefix or path.startswith(prefix + "/")


class ScopeGuard:
    def __init__(self, snapshot: ScopeSnapshot, *, revoked: bool = False):
        self.snapshot = snapshot
        self.revoked = revoked

    # ---------------------------------------------------------- time & category
    def check_active(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        if self.revoked:
            raise ScopeViolation("authorization has been revoked")
        if now < _parse_dt(self.snapshot.valid_from):
            raise ScopeViolation("authorization is not yet valid")
        if now >= _parse_dt(self.snapshot.expires_at):
            raise ScopeViolation("authorization has expired")

    def check_category(self, category: str) -> None:
        if category not in self.snapshot.allowed_categories:
            raise ScopeViolation(f"category {category!r} is not authorized for this assessment")

    @property
    def is_black_box(self) -> bool:
        return self.snapshot.assessment_mode == BLACK_BOX

    def check_task_mode(self, *, category: str, tool: str, identity_count: int = 0,
                        test_mode: str | None = None) -> None:
        """Operating-mode permission policy, bound to the signed snapshot (not to anything the caller says)."""
        from redteam.policy.modes import task_violations

        problems = task_violations(self.snapshot.assessment_mode, category=category, tool=tool,
                                   identity_count=identity_count, test_mode=test_mode)
        if problems:
            raise ScopeViolation("; ".join(problems))

    def asset(self, asset_id: str) -> dict[str, Any]:
        for a in self.snapshot.assets:
            if str(a["id"]) == str(asset_id):
                return a
        raise ScopeViolation(f"asset {asset_id} is not part of the authorization")

    # ---------------------------------------------------------- URLs
    def _port_allowed(self, scheme: str, port: int) -> bool:
        if self.snapshot.allowed_ports:
            return port in self.snapshot.allowed_ports
        return port == {"http": 80, "https": 443}[scheme]

    def check_url(self, url: str, *, resolve: bool = True) -> ResolvedTarget | None:
        self.check_active()
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeViolation(f"scheme {scheme!r} is not permitted")
        if parts.username or parts.password:
            raise ScopeViolation("URLs with embedded credentials are not permitted")
        host = (parts.hostname or "").lower()
        if not host:
            raise ScopeViolation("URL has no host")
        if not any(host_matches(host, p) for p in self.snapshot.allowed_hosts):
            raise ScopeViolation(f"host {host!r} is outside the authorized scope")
        try:
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation("invalid port") from exc
        if not self._port_allowed(scheme, port):
            raise ScopeViolation(f"port {port} is not authorized")
        path = normalize_path(parts.path)
        if not any(path_under(path, p) for p in self.snapshot.allowed_path_prefixes):
            raise ScopeViolation(f"path {path!r} is outside the authorized path prefixes")
        for ex in self.snapshot.excluded_paths:
            if path_under(path, ex) or fnmatch.fnmatch(path, ex):
                raise ScopeViolation(f"path {path!r} is explicitly excluded from testing")
        if not resolve:
            return None
        return self.check_host(host)

    def check_host(self, host: str) -> ResolvedTarget:
        cidrs = self.snapshot.private_cidrs if self.snapshot.allow_private_network else ()
        if self.is_black_box and get_settings().environment in ("staging", "production"):
            cidrs = ()  # Black Box never reaches private networks outside the development lab
        try:
            return resolve_and_check(host, cidrs)
        except BlockedDestination as exc:
            raise ScopeViolation(exc.reason) from exc

    def check_network_endpoint(self, host: str, port: int) -> ResolvedTarget:
        """For non-HTTP targets (databases): host must be an authorized host and port authorized."""
        self.check_active()
        if not any(host_matches(host, p) for p in self.snapshot.allowed_hosts):
            raise ScopeViolation(f"host {host!r} is outside the authorized scope")
        if self.snapshot.allowed_ports and port not in self.snapshot.allowed_ports:
            raise ScopeViolation(f"port {port} is not authorized")
        return self.check_host(host)

    def is_in_scope(self, url: str) -> bool:
        try:
            self.check_url(url, resolve=False)
            return True
        except ScopeViolation:
            return False


def snapshot_payload(snapshot: dict[str, Any], statement: str, responsible: str) -> bytes:
    return canonical_json({"snapshot": snapshot, "statement": statement, "responsible": responsible})


def signature_purpose(scope_snapshot: dict[str, Any]) -> str:
    return BLACK_BOX_SIGNATURE_PURPOSE if scope_snapshot.get("assessment_mode") == BLACK_BOX else AUTH_SIGNATURE_PURPOSE


def guard_from_record(scope_snapshot: dict[str, Any], statement: str, responsible: str, signature: str,
                      *, revoked: bool = False) -> ScopeGuard:
    """Build a guard only if the record's signature verifies - a tampered snapshot cannot widen scope."""
    if not verify_signature(snapshot_payload(scope_snapshot, statement, responsible), signature,
                            signature_purpose(scope_snapshot)):
        raise ScopeViolation("authorization record signature is invalid")
    return ScopeGuard(ScopeSnapshot.from_dict(scope_snapshot), revoked=revoked)
