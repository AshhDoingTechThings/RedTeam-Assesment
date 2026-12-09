"""Tamper-evident audit log: each organization has its own hash chain (seq, prev_hash -> hash).
Any modification or deletion of a past row breaks verification from that row onward."""
from __future__ import annotations

import hashlib
import uuid
from datetime import UTC
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from redteam.db.base import utcnow
from redteam.db.models import AuditLog
from redteam.security.crypto import canonical_json
from redteam.security.redaction import redact_obj

GENESIS = "0" * 64


def _row_hash(prev: str, org_id: str, seq: int, actor_type: str, actor_id: str, action: str, resource_type: str,
              resource_id: str, ip: str, details: dict[str, Any], created_at: str) -> str:
    payload = canonical_json({"prev": prev, "org": org_id, "seq": seq, "at": actor_type, "aid": actor_id,
                              "action": action, "rt": resource_type, "rid": resource_id, "ip": ip,
                              "details": details, "ts": created_at})
    return hashlib.sha256(payload).hexdigest()


def _ts(dt) -> str:
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC).isoformat()
