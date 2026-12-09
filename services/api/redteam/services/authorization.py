"""Creation of immutable, signed assessment authorization records."""
from __future__ import annotations

import ipaddress
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.db.base import utcnow
from redteam.db.models import (
    Asset,
    AssetType,
    Authorization,
    DomainVerification,
    Integration,
    ScopePolicy,
    VerificationMethod,
    VerificationStatus,
)
from redteam.policy.catalog import CATEGORIES
from redteam.scope.guard import AUTH_SIGNATURE_PURPOSE, host_matches, snapshot_payload
from redteam.security.crypto import sha256_hex, sign
from redteam.services.verification import asset_host

MAX_VALID_DAYS = 30


class AuthorizationError(ValueError):
    pass


def _verified_hosts(db: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID]) -> tuple[set[str], set[str]]:
    rows = db.execute(select(DomainVerification).where(
        DomainVerification.org_id == org_id, DomainVerification.asset_id.in_(asset_ids),
        DomainVerification.status == VerificationStatus.verified)).scalars().all()
    exact = {r.hostname for r in rows}
    dns_domains = {r.hostname for r in rows if r.method == VerificationMethod.dns_txt}
    return exact, dns_domains
