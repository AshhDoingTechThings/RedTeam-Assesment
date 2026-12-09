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
