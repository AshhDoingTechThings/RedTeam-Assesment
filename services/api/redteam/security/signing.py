"""Ed25519 signatures for scanner job envelopes.

The control plane holds the private key and its key id (``RT_JOB_SIGNING_KEY`` / ``RT_JOB_SIGNING_KEY_ID``).
Scanner workers hold only public keys (``RT_JOB_VERIFY_KEYS``), so a compromised scanner can verify jobs but
cannot mint them. Several verification keys may be active at once, which is how keys are rotated:
publish the new public key to scanners, switch the control plane to the new private key, then retire the old
public key once no unexpired job signed with it can still be in flight."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from redteam.config import get_settings

DEV_KEY_ID = "dev-insecure"


class SigningUnavailable(RuntimeError):
    """This process has no private job-signing key (scanner workers never do)."""


def _b64d(value: str) -> bytes:
    value = value.strip()
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def public_key_b64(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return _b64e(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def private_key_b64(key: Ed25519PrivateKey) -> str:
    return _b64e(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                   serialization.NoEncryption()))


def generate_keypair() -> tuple[str, str]:
    """Return (private_b64, public_b64) for a new Ed25519 key."""
    key = Ed25519PrivateKey.generate()
    return private_key_b64(key), public_key_b64(key)


@dataclass(frozen=True)
class Signer:
    key_id: str
    key: Ed25519PrivateKey

    def sign(self, data: bytes) -> str:
        return _b64e(self.key.sign(data))


def _dev_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"insecure-development-job-signing-key").digest())


@lru_cache
def job_signer() -> Signer:
    s = get_settings()
    raw = s.job_signing_key.get_secret_value()
    if raw:
        if not s.job_signing_key_id:
            raise SigningUnavailable("RT_JOB_SIGNING_KEY_ID must be set together with RT_JOB_SIGNING_KEY")
        seed = _b64d(raw)
        if len(seed) != 32:
            raise SigningUnavailable("RT_JOB_SIGNING_KEY must be a base64url-encoded 32-byte Ed25519 seed")
        return Signer(s.job_signing_key_id, Ed25519PrivateKey.from_private_bytes(seed))
    if s.environment in ("staging", "production"):
        raise SigningUnavailable(f"no job signing key in {s.environment}: this process cannot issue scanner jobs")
    return Signer(DEV_KEY_ID, _dev_private_key())


@lru_cache
def job_verify_keys() -> dict[str, Ed25519PublicKey]:
    s = get_settings()
    keys = {kid: Ed25519PublicKey.from_public_bytes(_b64d(pub)) for kid, pub in s.job_verify_keys.items()}
    if keys:
        return keys
    # No explicit verification keys: a control-plane process verifies with its own signing key (inline mode);
    # development/test fall back to the published development key. Staging/production scanners must be configured.
    if s.job_signing_key.get_secret_value():
        signer = job_signer()
        return {signer.key_id: signer.key.public_key()}
    if s.environment in ("staging", "production"):
        return {}
    return {DEV_KEY_ID: _dev_private_key().public_key()}


def verify(data: bytes, signature: str, key_id: str) -> bool:
    key = job_verify_keys().get(key_id)
    if key is None:
        return False
    try:
        key.verify(_b64d(signature), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def reset_caches() -> None:
    job_signer.cache_clear()
    job_verify_keys.cache_clear()
