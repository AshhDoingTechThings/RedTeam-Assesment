"""Secrets broker over an encrypted credential vault (AES-256-GCM, per-organization AAD).

* Plaintext is only returned to the job builder, which immediately seals it for the scanner plane.
* API responses expose only a short keyed fingerprint.
* Expired or revoked credentials are never released."""
from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from redteam.config import get_settings
from redteam.db.models import CredentialReference
from redteam.security.crypto import decrypt, derive_key, encrypt

PURPOSE = "credential-vault"


class SecretUnavailable(Exception):
    pass


def _aad(org_id: uuid.UUID, ref_id: uuid.UUID) -> bytes:
    return f"{org_id}:{ref_id}".encode()


def fingerprint(value: str) -> str:
    key = derive_key(get_settings().master_key_bytes, "credential-fingerprint")
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:12]


def store_secret(db: Session, *, org_id: uuid.UUID, kind: str, value: str, created_by: uuid.UUID | None,
                 expires_at: datetime | None = None) -> CredentialReference:
    if not value:
        raise ValueError("empty secret")
    ref_id = uuid.uuid4()
    ref = CredentialReference(id=ref_id, org_id=org_id, kind=kind,
                              ciphertext=encrypt(value.encode(), purpose=PURPOSE, aad=_aad(org_id, ref_id)),
                              fingerprint=fingerprint(value), expires_at=expires_at, created_by=created_by)
    db.add(ref)
    db.flush()
    return ref


def release_secret(db: Session, ref_id: uuid.UUID, org_id: uuid.UUID) -> str:
    ref = db.get(CredentialReference, ref_id)
    if ref is None or ref.org_id != org_id:
        raise SecretUnavailable("credential not found")
    if ref.revoked_at is not None:
        raise SecretUnavailable("credential revoked")
    if ref.expires_at is not None:
        exp = ref.expires_at if ref.expires_at.tzinfo else ref.expires_at.replace(tzinfo=UTC)
        if exp <= datetime.now(UTC):
            raise SecretUnavailable("credential expired")
    return decrypt(ref.ciphertext, purpose=PURPOSE, aad=_aad(ref.org_id, ref.id)).decode()


def revoke_secret(db: Session, ref_id: uuid.UUID, org_id: uuid.UUID) -> None:
    ref = db.get(CredentialReference, ref_id)
    if ref is not None and ref.org_id == org_id:
        ref.revoked_at = datetime.now(UTC)
        ref.ciphertext = b"\x00"  # destroy material; reference row stays for audit
