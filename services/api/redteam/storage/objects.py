"""Encrypted object storage for evidence, raw tool output and reports.

Objects are encrypted client-side (AES-256-GCM, AAD = object key) before reaching the backend, so the
S3-compatible store (MinIO/S3) or local disk only ever holds ciphertext. Integrity is additionally covered
by the SHA-256 of the plaintext stored in the database."""
from __future__ import annotations

import io
import os
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from redteam.config import get_settings
from redteam.security.crypto import decrypt, encrypt, sha256_hex

PURPOSE = "object-storage"


class Backend(Protocol):
    def put(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...


class LocalBackend:
    def __init__(self, root: str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if not str(p).startswith(str(self.root) + os.sep):
            raise ValueError("invalid object key")
        return p

    def put(self, key: str, data: bytes) -> None:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)


class S3Backend:
    def __init__(self) -> None:
        from minio import Minio

        s = get_settings()
        self.bucket = s.s3_bucket
        self.client = Minio(s.s3_endpoint, access_key=s.s3_access_key.get_secret_value(),
                            secret_key=s.s3_secret_key.get_secret_value(), secure=s.s3_secure)
        if not self.client.bucket_exists(self.bucket):
            self.client.make_bucket(self.bucket)

    def put(self, key: str, data: bytes) -> None:
        self.client.put_object(self.bucket, key, io.BytesIO(data), len(data),
                               content_type="application/octet-stream")

    def get(self, key: str) -> bytes:
        resp = self.client.get_object(self.bucket, key)
        try:
            return resp.read()
        finally:
            resp.close()
            resp.release_conn()

    def delete(self, key: str) -> None:
        self.client.remove_object(self.bucket, key)


class ObjectStore:
    def __init__(self, backend: Backend):
        self.backend = backend

    def put(self, key: str, plaintext: bytes) -> str:
        self.backend.put(key, encrypt(plaintext, purpose=PURPOSE, aad=key.encode()))
        return sha256_hex(plaintext)

    def get(self, key: str, expected_sha256: str | None = None) -> bytes:
        data = decrypt(self.backend.get(key), purpose=PURPOSE, aad=key.encode())
        if expected_sha256 and sha256_hex(data) != expected_sha256:
            raise ValueError("object integrity check failed")
        return data

    def delete(self, key: str) -> None:
        self.backend.delete(key)


@lru_cache
def get_store() -> ObjectStore:
    s = get_settings()
    return ObjectStore(S3Backend() if s.storage_backend == "s3" else LocalBackend(s.storage_local_path))
