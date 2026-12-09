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


def instructions(v: DomainVerification, asset: Asset) -> dict[str, str]:
    host, port, scheme = asset_host(asset)
    if v.method == VerificationMethod.dns_txt:
        return {"type": "TXT", "name": f"{DNS_PREFIX}.{host}", "value": f"redteam-verification={v.token}"}
    if v.method == VerificationMethod.http_file:
        netloc = host + (f":{port}" if port else "")
        return {"url": f"{scheme}://{netloc}{WELL_KNOWN_PATH}", "content": v.token}
    return {"document_reference": v.document_reference}


def _check_dns(v: DomainVerification) -> tuple[bool, str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = get_settings().dns_timeout_seconds
    try:
        answers = resolver.resolve(f"{DNS_PREFIX}.{v.hostname}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False, "TXT record not found"
    except dns.exception.DNSException as exc:
        return False, f"DNS lookup failed: {type(exc).__name__}"
    expected = f"redteam-verification={v.token}"
    for r in answers:
        if expected in b"".join(r.strings).decode(errors="ignore"):
            return True, ""
    return False, "TXT record present but token does not match"


def _check_file(db: Session, v: DomainVerification, asset: Asset) -> tuple[bool, str]:
    host, port, scheme = asset_host(asset)
    cidrs = private_cidrs_for(db, asset)
    now = datetime.now(UTC)
    snapshot = ScopeSnapshot(
        authorization_id="verification", org_id=str(asset.org_id), project_id=str(asset.project_id),
        environment="verification", assets=(), allowed_hosts=(host,),
        allowed_ports=(port,) if port else (), allowed_path_prefixes=("/.well-known/",), excluded_paths=(),
        allowed_categories=(), max_requests_per_second=1, max_concurrency=1, max_requests_total=5,
        allow_private_network=bool(cidrs), private_cidrs=tuple(cidrs), valid_from=now.isoformat(),
        expires_at=(now + timedelta(minutes=5)).isoformat())
    netloc = host + (f":{port}" if port else "")
    url = f"{scheme}://{netloc}{WELL_KNOWN_PATH}"
    try:
        with ScopedHttpClient(ScopeGuard(snapshot), budget=RequestBudget(5), rate=RateController(1, 1),
                              cancel_check=lambda: False, timeout=10, max_body_bytes=4096, max_retries=1) as http:
            ex = http.get(url, follow_redirects=True, max_redirects=2)
    except ScopeViolation as exc:
        return False, exc.reason
    except Exception as exc:
        return False, f"could not fetch verification file: {type(exc).__name__}"
    if ex.status != 200:
        return False, f"verification file returned HTTP {ex.status}"
    if ex.text.strip() != v.token:
        return False, "verification file content does not match the token"
    return True, ""


def check_verification(db: Session, v: DomainVerification, asset: Asset, approver_ok: bool = False) -> bool:
    v.attempts += 1
    v.last_checked_at = utcnow()
    if v.method == VerificationMethod.dns_txt:
        ok, reason = _check_dns(v)
    elif v.method == VerificationMethod.http_file:
        ok, reason = _check_file(db, v, asset)
    else:
        ok, reason = (approver_ok, "" if approver_ok else "requires approval by an organization administrator")
    if ok:
        v.status = VerificationStatus.verified
        v.verified_at = utcnow()
        v.failure_reason = ""
        asset.verification_status = VerificationStatus.verified
        asset.verified_at = v.verified_at
    else:
        v.status = VerificationStatus.failed if v.attempts >= 20 else VerificationStatus.pending
        v.failure_reason = reason[:500]
    return ok
