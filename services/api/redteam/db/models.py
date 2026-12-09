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
