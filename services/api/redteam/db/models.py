"""Normalized data model. Every tenant-owned table carries ``org_id`` and is covered by PostgreSQL RLS."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from redteam.db.base import Base, IdMixin, TimestampMixin, utcnow


def _enum(e: type[enum.Enum]) -> Enum:
    return Enum(e, native_enum=False, length=40, values_callable=lambda x: [m.value for m in x])


class StrEnum(str, enum.Enum):
    def __str__(self) -> str:
        return self.value


# ---------------------------------------------------------------- enums
class AssetType(StrEnum):
    web_application = "web_application"
    api = "api"
    repository = "repository"
    database = "database"
    cloud_account = "cloud_account"


class Criticality(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Environment(StrEnum):
    development = "development"
    staging = "staging"
    production = "production"


class VerificationStatus(StrEnum):
    unverified = "unverified"
    pending = "pending"
    verified = "verified"
    failed = "failed"


class VerificationMethod(StrEnum):
    dns_txt = "dns_txt"
    http_file = "http_file"
    documented_authorization = "documented_authorization"


class AssessmentStatus(StrEnum):
    draft = "draft"
    queued = "queued"
    running = "running"
    awaiting_approval = "awaiting_approval"
    paused = "paused"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class TaskStatus(StrEnum):
    proposed = "proposed"
    awaiting_approval = "awaiting_approval"
    approved = "approved"
    rejected = "rejected"
    blocked = "blocked"
    running = "running"
    succeeded = "succeeded"
    failed = "failed"
    skipped = "skipped"
    cancelled = "cancelled"


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Confidence(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"


class FindingVerification(StrEnum):
    """Suspected = indicator only; validated = reproduced by a controlled check; confirmed = impact proven
    with evidence (e.g. synthetic canary data read by an unauthorized identity)."""

    suspected = "suspected"
    validated = "validated"
    confirmed = "confirmed"
    unverified = "unverified"
    false_positive = "false_positive"


class ExposureClass(StrEnum):
    suspected_exposure = "suspected_exposure"
    configuration_weakness = "configuration_weakness"
    confirmed_authorization_failure = "confirmed_authorization_failure"
    verified_synthetic_data_access = "verified_synthetic_data_access"
    unverified = "unverified"


class FindingStatus(StrEnum):
    open = "open"
    in_remediation = "in_remediation"
    fixed = "fixed"
    accepted_risk = "accepted_risk"
    false_positive = "false_positive"


class ApprovalStatus(StrEnum):
    pending = "pending"
    approved = "approved"
    rejected = "rejected"
    expired = "expired"


class RemediationStatus(StrEnum):
    open = "open"
    in_progress = "in_progress"
    ready_for_retest = "ready_for_retest"
    verified_fixed = "verified_fixed"
    still_vulnerable = "still_vulnerable"
    wont_fix = "wont_fix"


# ---------------------------------------------------------------- identity & tenancy
class Organization(IdMixin, TimestampMixin, Base):
    __tablename__ = "organizations"
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(80), unique=True)


class User(IdMixin, TimestampMixin, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(String(320), unique=True)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(nullable=True)


class Role(IdMixin, Base):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(50), unique=True)
    description: Mapped[str] = mapped_column(String(300), default="")
    permissions: Mapped[list[Permission]] = relationship(secondary="role_permissions", lazy="selectin")


class Permission(IdMixin, Base):
    __tablename__ = "permissions"
    code: Mapped[str] = mapped_column(String(80), unique=True)
    description: Mapped[str] = mapped_column(String(300), default="")


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True
    )


class Membership(IdMixin, TimestampMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("org_id", "user_id"),)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id"))
    role: Mapped[Role] = relationship(lazy="joined")
    organization: Mapped[Organization] = relationship(lazy="joined")


class UserSession(IdMixin, Base):
    __tablename__ = "user_sessions"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column()
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(300), default="")


# ---------------------------------------------------------------- projects & assets
class Project(IdMixin, TimestampMixin, Base):
    __tablename__ = "projects"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    environment: Mapped[Environment] = mapped_column(_enum(Environment), default=Environment.staging)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class Asset(IdMixin, TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "identifier"),)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    asset_type: Mapped[AssetType] = mapped_column(_enum(AssetType))
    name: Mapped[str] = mapped_column(String(200))
    # Base URL for web/api, local path or clone URL for repositories, host:port for databases,
    # account id for cloud accounts.
    identifier: Mapped[str] = mapped_column(String(1000))
    criticality: Mapped[Criticality] = mapped_column(_enum(Criticality), default=Criticality.medium)
    verification_status: Mapped[VerificationStatus] = mapped_column(
        _enum(VerificationStatus), default=VerificationStatus.unverified
    )
    verified_at: Mapped[datetime | None] = mapped_column(nullable=True)
    integration_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("integrations.id"), nullable=True)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)


class DomainVerification(IdMixin, TimestampMixin, Base):
    __tablename__ = "domain_verifications"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    method: Mapped[VerificationMethod] = mapped_column(_enum(VerificationMethod))
    hostname: Mapped[str] = mapped_column(String(255))
    token: Mapped[str] = mapped_column(String(128))
    status: Mapped[VerificationStatus] = mapped_column(
        _enum(VerificationStatus), default=VerificationStatus.pending
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_checked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(nullable=True)
    failure_reason: Mapped[str] = mapped_column(String(500), default="")
    document_reference: Mapped[str] = mapped_column(String(500), default="")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class ScopePolicy(IdMixin, TimestampMixin, Base):
    __tablename__ = "scope_policies"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    environment: Mapped[Environment] = mapped_column(_enum(Environment), default=Environment.staging)
    asset_ids: Mapped[list[Any]] = mapped_column(default=list)
    allowed_hosts: Mapped[list[Any]] = mapped_column(default=list)
    allowed_ports: Mapped[list[Any]] = mapped_column(default=list)
    allowed_path_prefixes: Mapped[list[Any]] = mapped_column(default=list)
    excluded_paths: Mapped[list[Any]] = mapped_column(default=list)
    allowed_categories: Mapped[list[Any]] = mapped_column(default=list)
    max_requests_per_second: Mapped[float] = mapped_column(Float, default=2.0)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=2)
    max_requests_total: Mapped[int] = mapped_column(Integer, default=2000)
    allow_private_network: Mapped[bool] = mapped_column(Boolean, default=False)
    private_cidrs: Mapped[list[Any]] = mapped_column(default=list)
    valid_days: Mapped[int] = mapped_column(Integer, default=7)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class Authorization(IdMixin, Base):
    """Immutable, signed authorization record. Content columns can never be updated (DB trigger on
    PostgreSQL + no update path in the API); only ``revoked_at``/``revoked_by`` may be set once."""

    __tablename__ = "authorizations"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    scope_policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scope_policies.id"))
    responsible_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    statement: Mapped[str] = mapped_column(Text)
    scope_snapshot: Mapped[dict[str, Any]] = mapped_column()
    record_hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    valid_from: Mapped[datetime] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


# ---------------------------------------------------------------- credentials & integrations
class CredentialReference(IdMixin, TimestampMixin, Base):
    """Encrypted vault entry. The plaintext never leaves the secrets broker except sealed for a scanner job."""

    __tablename__ = "credential_references"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # bearer_token, cookie, header, basic, dsn, api_key, aws
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    fingerprint: Mapped[str] = mapped_column(String(16))
    expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class TestIdentity(IdMixin, TimestampMixin, Base):
    __tablename__ = "test_identities"
    __test__ = False  # not a pytest class
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    role_label: Mapped[str] = mapped_column(String(40), default="user")  # anonymous/user/staff/admin
    auth_type: Mapped[str] = mapped_column(String(20), default="bearer")  # none/bearer/cookie/header/basic
    header_name: Mapped[str] = mapped_column(String(100), default="")
    credential_ref_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credential_references.id"), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    provisioned_by_integration_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("integrations.id"), nullable=True
    )
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Integration(IdMixin, TimestampMixin, Base):
    __tablename__ = "integrations"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # postgres_audit, aws, test_account_provisioner, github
    name: Mapped[str] = mapped_column(String(200))
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)  # non-secret settings only
    credential_ref_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credential_references.id"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(30), default="configured")
    last_health_check_at: Mapped[datetime | None] = mapped_column(nullable=True)
    last_health_detail: Mapped[str] = mapped_column(String(500), default="")


# ---------------------------------------------------------------- assessments & agents
class Assessment(IdMixin, TimestampMixin, Base):
    __tablename__ = "assessments"
    __table_args__ = (
        CheckConstraint("assessment_mode IN ('external_black_box', 'authorized_full')", name="ck_assessments_mode"),
        CheckConstraint(
            "(assessment_mode = 'authorized_full' AND authorization_id IS NOT NULL AND scope_context IS NULL) OR "
            "(assessment_mode = 'external_black_box' AND authorization_id IS NULL AND scope_context IS NOT NULL)",
            name="ck_assessments_mode_context"),
        CheckConstraint("knowledge_mode IN ('black_box', 'grey_box', 'white_box')", name="knowledge"),
        CheckConstraint("authorization_scope IN ('external_discovery', 'authorized_adversarial')",
                        name="scope"),
        CheckConstraint(
            "(authorization_scope = 'external_discovery' AND assessment_mode = 'external_black_box' "
            " AND knowledge_mode = 'black_box') OR "
            "(authorization_scope = 'authorized_adversarial' AND assessment_mode = 'authorized_full')",
            name="scope_matches_mode"),
        Index("ix_assessments_org_mode_created", "org_id", "assessment_mode", "created_at"),
    )
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    # Full: the signed authorization record. Black Box: NULL, with a server-signed passive scope_context instead.
    authorization_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("authorizations.id"), nullable=True)
    assessment_mode: Mapped[str] = mapped_column(String(30), default="authorized_full",
                                                 server_default="authorized_full")
    # Two independent axes (assessment_mode above is the legacy name of authorization_scope).
    authorization_scope: Mapped[str] = mapped_column(String(30), default="authorized_adversarial",
                                                     server_default="authorized_adversarial")
    knowledge_mode: Mapped[str] = mapped_column(String(20), default="black_box", server_default="black_box")
    scope_context: Mapped[dict[str, Any] | None] = mapped_column(nullable=True)
    target_host: Mapped[str] = mapped_column(String(255), default="", server_default="")
    name: Mapped[str] = mapped_column(String(200))
    objective: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[AssessmentStatus] = mapped_column(_enum(AssessmentStatus), default=AssessmentStatus.draft)
    categories: Mapped[list[Any]] = mapped_column(default=list)
    identity_ids: Mapped[list[Any]] = mapped_column(default=list)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    retest_of_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assessments.id"), nullable=True)
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime | None] = mapped_column(nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    status_detail: Mapped[str] = mapped_column(String(1000), default="")


class AgentRun(IdMixin, TimestampMixin, Base):
    __tablename__ = "agent_runs"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    agent: Mapped[str] = mapped_column(String(60), default="chief")
    status: Mapped[str] = mapped_column(String(30), default="running")
    llm_provider: Mapped[str] = mapped_column(String(40), default="none")
    phase: Mapped[str] = mapped_column(String(40), default="plan")
    state: Mapped[dict[str, Any]] = mapped_column(default=dict)
    plan_rationale: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")


class AgentTask(IdMixin, TimestampMixin, Base):
    __tablename__ = "agent_tasks"
    __table_args__ = (Index("ix_agent_tasks_assessment_status", "assessment_id", "status"),)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"))
    agent_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"), index=True)
    catalog_key: Mapped[str] = mapped_column(String(200))
    agent: Mapped[str] = mapped_column(String(60))
    assessment_mode: Mapped[str] = mapped_column(String(30), default="authorized_full",
                                                 server_default="authorized_full")
    knowledge_mode: Mapped[str] = mapped_column(String(20), default="black_box", server_default="black_box")
    tool: Mapped[str] = mapped_column(String(60))
    category: Mapped[str] = mapped_column(String(60))
    mode: Mapped[str] = mapped_column(String(20), default="passive")
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    target: Mapped[str] = mapped_column(String(1000))
    params: Mapped[dict[str, Any]] = mapped_column(default=dict)
    priority: Mapped[int] = mapped_column(Integer, default=50)
    rationale: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[TaskStatus] = mapped_column(_enum(TaskStatus), default=TaskStatus.proposed)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    policy_decision: Mapped[dict[str, Any]] = mapped_column(default=dict)
    result_summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    started_at: Mapped[datetime | None] = mapped_column(nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)


class ScanRun(IdMixin, TimestampMixin, Base):
    __tablename__ = "scan_runs"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    agent_task_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_tasks.id"), nullable=True)
    tool_name: Mapped[str] = mapped_column(String(60))
    tool_version: Mapped[str] = mapped_column(String(60), default="")
    status: Mapped[str] = mapped_column(String(30), default="queued")
    started_at: Mapped[datetime | None] = mapped_column(nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    raw_output_key: Mapped[str] = mapped_column(String(500), default="")
    error: Mapped[str] = mapped_column(Text, default="")
    worker_id: Mapped[str] = mapped_column(String(120), default="")
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)


class AttackSurfaceItem(IdMixin, Base):
    __tablename__ = "attack_surface_items"
    __table_args__ = (UniqueConstraint("asset_id", "kind", "method", "location"),)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assessments.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(40))  # route, api_operation, technology, form, api_spec
    method: Mapped[str] = mapped_column(String(10), default="")
    location: Mapped[str] = mapped_column(String(1000))
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)


# ---------------------------------------------------------------- findings & evidence
class Finding(IdMixin, TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint"),
        Index("ix_findings_org_severity", "org_id", "severity"),
        Index("ix_findings_org_status", "org_id", "status"),
    )
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    last_assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    scan_run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scan_runs.id"), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    type_key: Mapped[str] = mapped_column(String(80))
    assessment_mode: Mapped[str] = mapped_column(String(30), default="authorized_full",
                                                 server_default="authorized_full")
    knowledge_mode: Mapped[str] = mapped_column(String(20), default="black_box", server_default="black_box")
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(60))
    description: Mapped[str] = mapped_column(Text, default="")
    endpoint: Mapped[str] = mapped_column(String(1000), default="")
    component: Mapped[str] = mapped_column(String(300), default="")
    cwe: Mapped[str] = mapped_column(String(20), default="")
    references: Mapped[list[Any]] = mapped_column(default=list)
    severity: Mapped[Severity] = mapped_column(_enum(Severity))
    cvss_vector: Mapped[str] = mapped_column(String(100), default="")
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0)
    business_impact: Mapped[str] = mapped_column(Text, default="")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[Confidence] = mapped_column(_enum(Confidence))
    verification: Mapped[FindingVerification] = mapped_column(_enum(FindingVerification))
    exposure_class: Mapped[ExposureClass | None] = mapped_column(_enum(ExposureClass), nullable=True)
    status: Mapped[FindingStatus] = mapped_column(_enum(FindingStatus), default=FindingStatus.open)
    testing_identity: Mapped[str] = mapped_column(String(200), default="")
    expected_permission: Mapped[str] = mapped_column(String(300), default="")
    observed_permission: Mapped[str] = mapped_column(String(300), default="")
    reproduction: Mapped[list[Any]] = mapped_column(default=list)
    remediation: Mapped[str] = mapped_column(Text, default="")
    tool_name: Mapped[str] = mapped_column(String(60), default="")
    tool_version: Mapped[str] = mapped_column(String(60), default="")
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    affected_endpoints: Mapped[list[Any]] = mapped_column(default=list)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    retest_result: Mapped[str] = mapped_column(String(40), default="")
    retested_at: Mapped[datetime | None] = mapped_column(nullable=True)
    history: Mapped[list[Any]] = mapped_column(default=list)


class Evidence(IdMixin, Base):
    __tablename__ = "evidence"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # http_exchange, screenshot, tool_output, canary_check
    storage_key: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    content_type: Mapped[str] = mapped_column(String(100), default="application/json")
    redacted: Mapped[bool] = mapped_column(Boolean, default=True)
    preview: Mapped[dict[str, Any]] = mapped_column(default=dict)
    tool_name: Mapped[str] = mapped_column(String(60), default="")
    tool_version: Mapped[str] = mapped_column(String(60), default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class CanaryResource(IdMixin, TimestampMixin, Base):
    """Owner-controlled synthetic record used to prove (or disprove) access beyond its permission boundary."""

    __tablename__ = "canary_resources"
    __table_args__ = (UniqueConstraint("project_id", "marker"),)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(20), default="object")  # object (BOLA) | function (BFLA)
    # Unique per project only: function markers are defined by the target, and a platform-wide constraint would
    # both block other tenants and reveal whether another tenant uses a marker.
    marker: Mapped[str] = mapped_column(String(80))
    # Either a pre-created resource URL, or a create request run with the owner identity.
    resource_url: Mapped[str] = mapped_column(String(1000), default="")
    read_url_template: Mapped[str] = mapped_column(String(1000), default="")
    create_request: Mapped[dict[str, Any]] = mapped_column(default=dict)
    cleanup_url_template: Mapped[str] = mapped_column(String(1000), default="")
    owner_identity_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("test_identities.id"))
    # {identity_id: "allow" | "deny"}
    expected_access: Mapped[dict[str, Any]] = mapped_column(default=dict)
    status: Mapped[str] = mapped_column(String(30), default="registered")
    last_result: Mapped[dict[str, Any]] = mapped_column(default=dict)
    cleaned_up_at: Mapped[datetime | None] = mapped_column(nullable=True)


class Approval(IdMixin, TimestampMixin, Base):
    __tablename__ = "approvals"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    agent_task_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agent_tasks.id", ondelete="CASCADE"))
    requested_by_agent: Mapped[str] = mapped_column(String(60))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[ApprovalStatus] = mapped_column(_enum(ApprovalStatus), default=ApprovalStatus.pending)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(nullable=True)
    comment: Mapped[str] = mapped_column(Text, default="")


class RemediationTask(IdMixin, TimestampMixin, Base):
    __tablename__ = "remediation_tasks"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    root_cause: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[RemediationStatus] = mapped_column(_enum(RemediationStatus), default=RemediationStatus.open)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    due_date: Mapped[datetime | None] = mapped_column(nullable=True)


class Report(IdMixin, Base):
    __tablename__ = "reports"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="ready")
    assessment_mode: Mapped[str] = mapped_column(String(30), default="authorized_full",
                                                 server_default="authorized_full")
    knowledge_mode: Mapped[str] = mapped_column(String(20), default="black_box", server_default="black_box")
    storage_key: Mapped[str] = mapped_column(String(500), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    generated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Notification(IdMixin, Base):
    __tablename__ = "notifications"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(40))
    title: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(String(500), default="")
    read_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class MonitoringSchedule(IdMixin, TimestampMixin, Base):
    __tablename__ = "monitoring_schedules"
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    authorization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("authorizations.id"))
    name: Mapped[str] = mapped_column(String(200))
    categories: Mapped[list[Any]] = mapped_column(default=list)
    identity_ids: Mapped[list[Any]] = mapped_column(default=list)
    interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    next_run_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_assessment_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assessments.id"), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class AuditLog(Base):
    """Append-only, hash-chained audit trail (per organization; org_id NULL = platform chain)."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_org_seq", "org_id", "seq"),)
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    org_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("organizations.id"), nullable=True)
    seq: Mapped[int] = mapped_column(BigInteger, default=0)
    actor_type: Mapped[str] = mapped_column(String(20))  # user, agent, system
    actor_id: Mapped[str] = mapped_column(String(100), default="")
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource_type: Mapped[str] = mapped_column(String(60), default="")
    resource_id: Mapped[str] = mapped_column(String(100), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


TENANT_TABLES = [
    t.name for t in Base.metadata.sorted_tables if "org_id" in t.columns and t.name not in ("memberships",)
]
