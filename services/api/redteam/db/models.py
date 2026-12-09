"""Normalized data model. Every tenant-owned table carries ``org_id`` and is covered by PostgreSQL RLS."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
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
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    authorization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("authorizations.id"))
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
