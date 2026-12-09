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


def validate_policy(db: Session, policy: ScopePolicy) -> list[Asset]:
    if not policy.asset_ids:
        raise AuthorizationError("scope policy has no assets")
    assets = db.execute(select(Asset).where(Asset.id.in_([uuid.UUID(str(a)) for a in policy.asset_ids]),
                                            Asset.org_id == policy.org_id,
                                            Asset.project_id == policy.project_id)).scalars().all()
    if len(assets) != len(policy.asset_ids):
        raise AuthorizationError("scope policy references assets outside this project")
    unverified = [a.name for a in assets if a.verification_status != VerificationStatus.verified]
    if unverified:
        raise AuthorizationError(f"ownership not verified for: {', '.join(unverified)}")
    for c in policy.allowed_categories:
        if c not in CATEGORIES:
            raise AuthorizationError(f"unknown category {c}")
    exact, dns_domains = _verified_hosts(db, policy.org_id, [a.id for a in assets])
    for pattern in policy.allowed_hosts:
        p = pattern.lower()
        if p.startswith("*."):
            if p[2:] not in dns_domains:
                raise AuthorizationError(f"wildcard {p} requires DNS verification of {p[2:]}")
        elif p not in exact:
            raise AuthorizationError(f"host {p} has not been verified by any asset in this policy")
    for a in assets:
        if a.asset_type in (AssetType.web_application, AssetType.api, AssetType.database):
            host = asset_host(a)[0]
            if not any(host_matches(host, p) for p in policy.allowed_hosts):
                raise AuthorizationError(f"asset {a.name} host {host} is not in allowed_hosts")
    if policy.allow_private_network:
        approved = []
        for integ in db.execute(select(Integration).where(Integration.org_id == policy.org_id,
                                                          Integration.kind == "private_network",
                                                          Integration.status == "approved")).scalars():
            approved.extend(ipaddress.ip_network(c, strict=False) for c in integ.config.get("cidrs", []))
        for c in policy.private_cidrs:
            net = ipaddress.ip_network(c, strict=False)
            if not any(net.version == a.version and net.subnet_of(a) for a in approved):  # type: ignore[arg-type]
                raise AuthorizationError(f"private CIDR {c} is not covered by an approved private-network integration")
    if policy.max_requests_per_second <= 0 or policy.max_requests_per_second > 50:
        raise AuthorizationError("max_requests_per_second must be between 0 and 50")
    return list(assets)


def create_authorization(db: Session, policy: ScopePolicy, *, responsible_user_id: uuid.UUID, statement: str,
                         valid_days: int | None = None) -> Authorization:
    if len(statement.strip()) < 40:
        raise AuthorizationError("authorization statement must describe the authority to test (min 40 chars)")
    assets = validate_policy(db, policy)
    auth_id = uuid.uuid4()
    now = utcnow()
    days = max(1, min(valid_days or policy.valid_days, MAX_VALID_DAYS))
    expires = now + timedelta(days=days)
    snapshot: dict[str, Any] = {
        "authorization_id": str(auth_id), "org_id": str(policy.org_id), "project_id": str(policy.project_id),
        "scope_policy_id": str(policy.id), "environment": policy.environment.value,
        "assets": [{"id": str(a.id), "type": a.asset_type.value, "identifier": a.identifier, "name": a.name,
                    "criticality": a.criticality.value, "attributes": a.attributes or {}} for a in assets],
        "allowed_hosts": sorted({h.lower() for h in policy.allowed_hosts}),
        "allowed_ports": sorted({int(p) for p in policy.allowed_ports}),
        "allowed_path_prefixes": list(policy.allowed_path_prefixes) or ["/"],
        "excluded_paths": list(policy.excluded_paths),
        "allowed_categories": sorted(set(policy.allowed_categories)),
        "max_requests_per_second": policy.max_requests_per_second, "max_concurrency": policy.max_concurrency,
        "max_requests_total": policy.max_requests_total, "allow_private_network": policy.allow_private_network,
        "private_cidrs": list(policy.private_cidrs) if policy.allow_private_network else [],
        "valid_from": now.isoformat(), "expires_at": expires.isoformat(),
    }
    payload = snapshot_payload(snapshot, statement.strip(), str(responsible_user_id))
    auth = Authorization(id=auth_id, org_id=policy.org_id, project_id=policy.project_id, scope_policy_id=policy.id,
                         responsible_user_id=responsible_user_id, statement=statement.strip(),
                         scope_snapshot=snapshot, record_hash=sha256_hex(payload),
                         signature=sign(payload, AUTH_SIGNATURE_PURPOSE), created_at=now, valid_from=now,
                         expires_at=expires)
    db.add(auth)
    db.flush()
    return auth


def verify_record(auth: Authorization) -> bool:
    from redteam.security.crypto import verify_signature

    payload = snapshot_payload(auth.scope_snapshot, auth.statement, str(auth.responsible_user_id))
    return sha256_hex(payload) == auth.record_hash and verify_signature(payload, auth.signature,
                                                                       AUTH_SIGNATURE_PURPOSE)
