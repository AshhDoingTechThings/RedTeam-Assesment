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


def record(db: Session, *, org_id: uuid.UUID | None, actor_type: str, actor_id: str | uuid.UUID | None, action: str,
           resource_type: str = "", resource_id: str | uuid.UUID | None = "", details: dict[str, Any] | None = None,
           ip: str = "") -> AuditLog:
    if db.get_bind().dialect.name == "postgresql":
        # Serialize chain appends per organization for the rest of this transaction.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"audit:{org_id}"})
    last = db.execute(
        select(AuditLog).where(AuditLog.org_id.is_(None) if org_id is None else AuditLog.org_id == org_id)
        .order_by(AuditLog.seq.desc()).limit(1)
    ).scalar_one_or_none()
    prev = last.hash if last else GENESIS
    seq = (last.seq + 1) if last else 1
    clean = redact_obj(details or {})
    now = utcnow()
    created = now.replace(microsecond=(now.microsecond // 1000) * 1000)
    entry = AuditLog(org_id=org_id, seq=seq, actor_type=actor_type, actor_id=str(actor_id or ""), action=action,
                     resource_type=resource_type, resource_id=str(resource_id or ""), ip=ip, details=clean,
                     created_at=created, prev_hash=prev)
    entry.hash = _row_hash(prev, str(org_id or ""), seq, actor_type, entry.actor_id, action, resource_type,
                           entry.resource_id, ip, clean, _ts(created))
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session, org_id: uuid.UUID | None) -> dict[str, Any]:
    rows = db.execute(
        select(AuditLog).where(AuditLog.org_id.is_(None) if org_id is None else AuditLog.org_id == org_id)
        .order_by(AuditLog.seq.asc())
    ).scalars()
    prev = GENESIS
    expected_seq = 1
    count = 0
    for r in rows:
        count += 1
        h = _row_hash(prev, str(r.org_id or ""), r.seq, r.actor_type, r.actor_id, r.action, r.resource_type,
                      r.resource_id, r.ip, r.details, _ts(r.created_at))
        if r.seq != expected_seq or r.prev_hash != prev or r.hash != h:
            return {"valid": False, "entries": count, "first_invalid_seq": r.seq, "first_invalid_id": r.id}
        prev = r.hash
        expected_seq += 1
    return {"valid": True, "entries": count, "head": prev}
