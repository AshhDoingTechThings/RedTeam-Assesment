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


class IdentityIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    role_label: Literal["anonymous", "user", "staff", "admin"] = "user"
    auth_type: Literal["none", "bearer", "cookie", "header", "basic"] = "bearer"
    header_name: str = Field(default="", max_length=100, pattern=r"^[A-Za-z0-9-]*$")
    secret: str = Field(default="", max_length=8000)
    expires_at: datetime | None = None


class IdentityOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    role_label: str
    auth_type: str
    header_name: str
    expires_at: datetime | None
    active: bool
    credential_fingerprint: str = ""
    created_at: datetime


class IntegrationIn(BaseModel):
    kind: Literal["postgres_audit", "aws", "private_network", "test_account_provisioner"]
    name: str = Field(min_length=1, max_length=200)
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str = Field(default="", max_length=8000)


class IntegrationOut(ORM):
    id: uuid.UUID
    kind: str
    name: str
    config: dict[str, Any]
    status: str
    last_health_check_at: datetime | None
    last_health_detail: str
    has_credential: bool = False
    created_at: datetime


class CanaryIn(BaseModel):
    asset_id: uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["object", "function"] = "object"
    marker: str | None = Field(default=None, min_length=12, max_length=80, pattern=r"^[A-Za-z0-9_-]+$")
    resource_url: str = Field(default="", max_length=1000)
    read_url_template: str = Field(default="", max_length=1000)
    create_request: dict[str, Any] = Field(default_factory=dict)
    cleanup_url_template: str = Field(default="", max_length=1000)
    owner_identity_id: uuid.UUID
    expected_access: dict[str, Literal["allow", "deny"]] = Field(default_factory=dict)


class CanaryOut(ORM):
    id: uuid.UUID
    asset_id: uuid.UUID
    name: str
    kind: str
    marker: str
    resource_url: str
    read_url_template: str
    create_request: dict[str, Any]
    cleanup_url_template: str
    owner_identity_id: uuid.UUID
    expected_access: dict[str, Any]
    status: str
    last_result: dict[str, Any]
    cleaned_up_at: datetime | None
    created_at: datetime


# ---------------------------------------------------------------- assessments
class AssessmentIn(BaseModel):
    """Launch request. ``assessment_mode`` selects the permission policy; the server derives everything else from
    the mode (Full: the signed authorization; Black Box: a server-synthesized passive scope). Fields that belong
    to the other mode are rejected, never silently honoured."""

    model_config = ConfigDict(extra="forbid")
    # Authorization scope. Either name is accepted: external_discovery == external_black_box,
    # authorized_adversarial == authorized_full. The two fields must agree when both are sent.
    assessment_mode: Literal["authorized_full", "external_black_box"] | None = None
    authorization_scope: Literal["external_discovery", "authorized_adversarial"] | None = None
    # Knowledge given to the agents. External Discovery is always black_box; omitted for an authorized
    # assessment, it is inferred from the categories and identities requested.
    knowledge_mode: Literal["black_box", "grey_box", "white_box"] | None = None
    authorization_id: uuid.UUID | None = None  # Full only
    asset_id: uuid.UUID | None = None  # Black Box only
    acknowledge: bool = False  # Black Box only: acknowledgement of the passive-only limitations
    name: str = Field(min_length=1, max_length=200)
    objective: str = Field(default="", max_length=4000)
    categories: list[str] = Field(default_factory=list)
    identity_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)

    @property
    def resolved_mode(self) -> str:
        from_scope = {"external_discovery": "external_black_box", "authorized_adversarial": "authorized_full"}
        return self.assessment_mode or from_scope.get(self.authorization_scope or "", "authorized_full")

    def mode_problems(self) -> list[str]:
        if self.assessment_mode and self.authorization_scope:
            scope_of = {"external_black_box": "external_discovery", "authorized_full": "authorized_adversarial"}
            if scope_of[self.assessment_mode] != self.authorization_scope:
                return ["assessment_mode and authorization_scope disagree"]
        if self.resolved_mode == "external_black_box" and self.knowledge_mode not in (None, "black_box"):
            return ["External Discovery is always Black Box: internal knowledge requires an authorized engagement"]
        if self.resolved_mode == "authorized_full":
            out = [] if self.authorization_id else ["authorization_id is required for an Authorized Full assessment"]
            if self.asset_id:
                out.append("asset_id is only used by External Discovery assessments")
            if not self.categories:
                out.append("select at least one test category")
            return out
        out = [] if self.asset_id else ["asset_id is required for an External Black Box assessment"]
        if self.authorization_id:
            out.append("External Discovery assessments do not use an authorization record")
        if self.identity_ids:
            out.append("test identities (authenticated access) are not available in External Discovery mode")
        return out


class AssessmentOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    authorization_id: uuid.UUID | None
    assessment_mode: str
    authorization_scope: str
    knowledge_mode: str
    target_host: str
    name: str
    objective: str
    status: str
    categories: list[Any]
    identity_ids: list[Any]
    retest_of_id: uuid.UUID | None
    request_count: int
    started_at: datetime | None
    completed_at: datetime | None
    status_detail: str
    created_at: datetime


class TaskOut(ORM):
    id: uuid.UUID
    assessment_mode: str
    knowledge_mode: str
    agent: str
    tool: str
    category: str
    mode: str
    asset_id: uuid.UUID | None
    target: str
    priority: int
    rationale: str
    status: str
    requires_approval: bool
    policy_decision: dict[str, Any]
    result_summary: dict[str, Any]
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class ApprovalOut(ORM):
    id: uuid.UUID
    assessment_id: uuid.UUID
    agent_task_id: uuid.UUID
    requested_by_agent: str
    reason: str
    status: str
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    comment: str
    created_at: datetime


class DecisionIn(BaseModel):
    approve: bool
    comment: str = Field(default="", max_length=2000)


class FindingOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    assessment_id: uuid.UUID
    assessment_mode: str
    knowledge_mode: str
    last_assessment_id: uuid.UUID
    asset_id: uuid.UUID | None
    type_key: str
    title: str
    category: str
    description: str
    endpoint: str
    component: str
    cwe: str
    references: list[Any]
    severity: str
    cvss_vector: str
    cvss_score: float
    business_impact: str
    risk_score: float
    confidence: str
    verification: str
    exposure_class: str | None
    status: str
    testing_identity: str
    expected_permission: str
    observed_permission: str
    reproduction: list[Any]
    remediation: str
    tool_name: str
    tool_version: str
    occurrences: int
    affected_endpoints: list[str] = []
    first_seen: datetime
    last_seen: datetime
    retest_result: str
    history: list[Any]


class FindingUpdateIn(BaseModel):
    status: Literal["open", "in_remediation", "accepted_risk", "false_positive"]
    comment: str = Field(default="", max_length=2000)


class EvidenceOut(ORM):
    id: uuid.UUID
    finding_id: uuid.UUID | None
    assessment_id: uuid.UUID
    kind: str
    sha256: str
    size_bytes: int
    content_type: str
    redacted: bool
    preview: dict[str, Any]
    tool_name: str
    tool_version: str
    created_at: datetime


class RemediationOut(ORM):
    id: uuid.UUID
    finding_id: uuid.UUID
    title: str
    description: str
    root_cause: str
    status: str
    assignee_id: uuid.UUID | None
    due_date: datetime | None
    created_at: datetime


class RemediationUpdateIn(BaseModel):
    status: Literal["open", "in_progress", "ready_for_retest", "wont_fix"] | None = None
    assignee_id: uuid.UUID | None = None
    due_date: datetime | None = None


class ReportIn(BaseModel):
    format: Literal["pdf", "html", "json"]


class ReportOut(ORM):
    id: uuid.UUID
    assessment_id: uuid.UUID
    assessment_mode: str
    knowledge_mode: str
    format: str
    status: str
    sha256: str
    size_bytes: int
    created_at: datetime


class MonitoringIn(BaseModel):
    authorization_id: uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    categories: list[str] = Field(min_length=1)
    identity_ids: list[uuid.UUID] = Field(default_factory=list)
    interval_hours: int = Field(default=24, ge=1, le=24 * 30)


class MonitoringOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    authorization_id: uuid.UUID
    name: str
    categories: list[Any]
    interval_hours: int
    next_run_at: datetime
    last_assessment_id: uuid.UUID | None
    enabled: bool
