"""Scope enforcement. A ScopeGuard is built only from a signed authorization snapshot and is consulted for
every URL, redirect hop, host connection and task. It cannot be widened at runtime."""
from __future__ import annotations

import fnmatch
import posixpath
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from redteam.net.guard import BlockedDestination, ResolvedTarget, resolve_and_check
from redteam.security.crypto import canonical_json, verify_signature

AUTH_SIGNATURE_PURPOSE = "authorization-record"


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
        )
