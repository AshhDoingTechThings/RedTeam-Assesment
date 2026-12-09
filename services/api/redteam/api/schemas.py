"""Request/response schemas. Inputs are strictly validated; outputs never include secret material."""
from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from redteam.policy.catalog import CATEGORIES

HOST_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------- auth
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field(min_length=1, max_length=200)
    organization_name: str = Field(min_length=2, max_length=200)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=256)


class MfaCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=8, pattern=r"^\d+$")


class UserOut(ORM):
    id: uuid.UUID
    email: str
    full_name: str
    mfa_enabled: bool


class MembershipOut(BaseModel):
    org_id: uuid.UUID
    org_name: str
    role: str
    permissions: list[str]


class MeOut(BaseModel):
    user: UserOut
    memberships: list[MembershipOut]
    mfa_pending: bool = False


class MemberIn(BaseModel):
    email: EmailStr
    role: Literal["owner", "admin", "analyst", "viewer"]


# ---------------------------------------------------------------- projects & assets
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    environment: Literal["development", "staging", "production"] = "staging"


class ProjectOut(ORM):
    id: uuid.UUID
    name: str
    description: str
    environment: str
    created_at: datetime


class AssetIn(BaseModel):
    asset_type: Literal["web_application", "api", "repository", "database", "cloud_account"]
    name: str = Field(min_length=1, max_length=200)
    identifier: str = Field(min_length=1, max_length=1000)
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    integration_id: uuid.UUID | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("attributes")
    @classmethod
    def _attrs(cls, v: dict[str, Any]) -> dict[str, Any]:
        allowed = {"protected_url", "login_url", "logout_url", "logout_method", "api_spec_paths", "schemas",
                   "tenant_columns", "rulesets", "description"}
        unknown = set(v) - allowed
        if unknown:
            raise ValueError(f"unsupported attributes: {', '.join(sorted(unknown))}")
        return v

    def validate_identifier(self) -> None:
        if self.asset_type in ("web_application", "api"):
            p = urlsplit(self.identifier)
            if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
                raise ValueError("identifier must be an http(s) base URL without credentials")
        if self.asset_type == "database" and "@" in self.identifier:
            raise ValueError("database identifier must be host:port/dbname - credentials go in an integration")


class AssetOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    asset_type: str
    name: str
    identifier: str
    criticality: str
    verification_status: str
    verified_at: datetime | None
    integration_id: uuid.UUID | None
    attributes: dict[str, Any]
    created_at: datetime


class VerificationIn(BaseModel):
    method: Literal["dns_txt", "http_file", "documented_authorization"]
    document_reference: str = Field(default="", max_length=500)


class VerificationOut(ORM):
    id: uuid.UUID
    asset_id: uuid.UUID
    method: str
    hostname: str
    status: str
    attempts: int
    failure_reason: str
    verified_at: datetime | None
    document_reference: str
    instructions: dict[str, str] = {}


class ScopePolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    environment: Literal["development", "staging", "production"] = "staging"
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    allowed_hosts: list[str] = Field(min_length=1, max_length=50)
    allowed_ports: list[int] = Field(default_factory=list, max_length=20)
    allowed_path_prefixes: list[str] = Field(default_factory=lambda: ["/"], max_length=50)
    excluded_paths: list[str] = Field(default_factory=list, max_length=100)
    allowed_categories: list[str] = Field(min_length=1)
    max_requests_per_second: float = Field(default=2.0, gt=0, le=50)
    max_concurrency: int = Field(default=2, ge=1, le=16)
    max_requests_total: int = Field(default=2000, ge=10, le=200_000)
    allow_private_network: bool = False
    private_cidrs: list[str] = Field(default_factory=list, max_length=20)
    valid_days: int = Field(default=7, ge=1, le=30)

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        out = []
        for h in v:
            h = h.strip().lower().rstrip(".")
            try:
                ipaddress.ip_address(h)
                out.append(h)
                continue
            except ValueError:
                pass
            if not HOST_RE.match(h) or h in ("*", "*.com"):
                raise ValueError(f"invalid host pattern {h!r}")
            out.append(h)
        return out

    @field_validator("allowed_categories")
    @classmethod
    def _cats(cls, v: list[str]) -> list[str]:
        bad = [c for c in v if c not in CATEGORIES]
        if bad:
            raise ValueError(f"unknown categories: {bad}")
        return v

    @field_validator("allowed_ports")
    @classmethod
    def _ports(cls, v: list[int]) -> list[int]:
        if any(p < 1 or p > 65535 for p in v):
            raise ValueError("invalid port")
        return v

    @field_validator("allowed_path_prefixes", "excluded_paths")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        for p in v:
            if not p.startswith("/") or ".." in p or len(p) > 300:
                raise ValueError(f"invalid path {p!r}")
        return v

    @field_validator("private_cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        return [str(ipaddress.ip_network(c, strict=False)) for c in v]


class ScopePolicyOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    environment: str
    asset_ids: list[Any]
    allowed_hosts: list[Any]
    allowed_ports: list[Any]
    allowed_path_prefixes: list[Any]
    excluded_paths: list[Any]
    allowed_categories: list[Any]
    max_requests_per_second: float
    max_concurrency: int
    max_requests_total: int
    allow_private_network: bool
    private_cidrs: list[Any]
    valid_days: int
    created_at: datetime


class AuthorizationIn(BaseModel):
    scope_policy_id: uuid.UUID
    statement: str = Field(min_length=40, max_length=5000)
    valid_days: int | None = Field(default=None, ge=1, le=30)
    confirm: Literal[True]


class AuthorizationOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    scope_policy_id: uuid.UUID
    responsible_user_id: uuid.UUID
    statement: str
    scope_snapshot: dict[str, Any]
    record_hash: str
    created_at: datetime
    valid_from: datetime
    expires_at: datetime
    revoked_at: datetime | None
