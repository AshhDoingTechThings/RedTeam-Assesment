"""Symmetric crypto helpers: AES-256-GCM envelopes with HKDF subkeys, HMAC signing, canonical hashing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from redteam.config import get_settings

ENVELOPE_VERSION = b"\x01"


def derive_key(root: bytes, purpose: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose.encode()).derive(root)


def encrypt(plaintext: bytes, *, purpose: str, aad: bytes = b"", root: bytes | None = None) -> bytes:
    key = derive_key(root or get_settings().master_key_bytes, purpose)
    nonce = os.urandom(12)
    return ENVELOPE_VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(blob: bytes, *, purpose: str, aad: bytes = b"", root: bytes | None = None) -> bytes:
    if not blob or blob[:1] != ENVELOPE_VERSION:
        raise ValueError("unsupported envelope")
    key = derive_key(root or get_settings().master_key_bytes, purpose)
    return AESGCM(key).decrypt(blob[1:13], blob[13:], aad)


def canonical_json(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign(data: bytes, purpose: str) -> str:
    key = derive_key(get_settings().signing_key_bytes, purpose)
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def verify_signature(data: bytes, signature: str, purpose: str) -> bool:
    return hmac.compare_digest(sign(data, purpose), signature)


def token_urlsafe(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Session/CSRF tokens are stored hashed (keyed) so a DB leak does not yield live sessions."""
    key = derive_key(get_settings().signing_key_bytes, "session-token")
    return hmac.new(key, token.encode(), hashlib.sha256).hexdigest()


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode())
