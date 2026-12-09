"""Ownership verification: DNS TXT record or owner-controlled verification file. Non-HTTP assets
(repositories, databases, cloud accounts) use documented authorization from an administrator."""
from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
from sqlalchemy.orm import Session

from redteam.config import get_settings
from redteam.db.base import utcnow
from redteam.db.models import (
    Asset,
    AssetType,
    DomainVerification,
    Integration,
    VerificationMethod,
    VerificationStatus,
)
from redteam.net.control import RateController, RequestBudget
from redteam.net.http import ScopedHttpClient
from redteam.scope.guard import ScopeGuard, ScopeSnapshot, ScopeViolation
from redteam.security.crypto import token_urlsafe

WELL_KNOWN_PATH = "/.well-known/redteam-verification.txt"
DNS_PREFIX = "_redteam-verification"


def asset_host(asset: Asset) -> tuple[str, int | None, str]:
    if asset.asset_type in (AssetType.web_application, AssetType.api):
        p = urlsplit(asset.identifier)
        return (p.hostname or "").lower(), p.port, p.scheme or "https"
    if asset.asset_type == AssetType.database:
        ident = asset.identifier.split("://")[-1].split("/")[0]
        host, _, port = ident.rpartition(":") if ":" in ident else (ident, "", "")
        return host.lower(), int(port) if port.isdigit() else None, "tcp"
    return asset.identifier.lower(), None, ""


def private_cidrs_for(db: Session, asset: Asset) -> list[str]:
    """CIDRs from an approved private-network integration attached to the asset (if any)."""
    if not asset.integration_id:
        return []
    integ = db.get(Integration, asset.integration_id)
    if integ and integ.org_id == asset.org_id and integ.kind == "private_network" and integ.status == "approved":
        return [str(ipaddress.ip_network(c, strict=False)) for c in integ.config.get("cidrs", [])]
    return []


def start_verification(db: Session, asset: Asset, method: VerificationMethod, user_id: Any,
                       document_reference: str = "") -> DomainVerification:
    host, _, _ = asset_host(asset)
    if method in (VerificationMethod.dns_txt, VerificationMethod.http_file) and asset.asset_type not in (
            AssetType.web_application, AssetType.api):
        raise ValueError("DNS/file verification applies to web applications and APIs")
    if method == VerificationMethod.documented_authorization and not document_reference.strip():
        raise ValueError("documented authorization requires a document reference (contract, ticket, letter)")
    v = DomainVerification(org_id=asset.org_id, asset_id=asset.id, method=method, hostname=host,
                           token=f"rtv-{token_urlsafe(24)}", requested_by=user_id,
                           document_reference=document_reference.strip()[:500])
    db.add(v)
    asset.verification_status = VerificationStatus.pending
    db.flush()
    return v
