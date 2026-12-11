"""Per-finding evidence integrity manifest.

Each stored ``Evidence`` row is already content-addressed by ``sha256``. A manifest binds a finding's evidence
together under one deterministic hash, so a report or the operator console can show an integrity digest and later
re-verify that no evidence row was altered, removed or re-pointed. The manifest hashes only metadata
(kind, per-item sha256, size, storage key) - never evidence contents, which stay redacted in object storage."""
from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.db.models import Evidence
from redteam.security.crypto import canonical_json

MANIFEST_ALGO = "sha256"


def _items(rows: list[Evidence]) -> list[dict[str, Any]]:
    # Deterministic order: by sha256 then id, so the manifest hash does not depend on row insertion order.
    ordered = sorted(rows, key=lambda e: (e.sha256, str(e.id)))
    return [{"id": str(e.id), "kind": e.kind, "sha256": e.sha256, "size_bytes": int(e.size_bytes or 0),
             "storage_key": e.storage_key, "tool": e.tool_name} for e in ordered]


def manifest_hash(items: list[dict[str, Any]]) -> str:
    # Order-independent: sort by (sha256, storage_key) so the digest depends only on the evidence set.
    body = sorted(({"kind": i["kind"], "sha256": i["sha256"], "size_bytes": i["size_bytes"],
                    "storage_key": i["storage_key"]} for i in items),
                  key=lambda i: (i["sha256"], i["storage_key"]))
    return hashlib.sha256(canonical_json({"algo": MANIFEST_ALGO, "items": body})).hexdigest()


def evidence_manifest(db: Session, finding_id: uuid.UUID) -> dict[str, Any]:
    """Build the integrity manifest for one finding's stored evidence."""
    rows = list(db.execute(select(Evidence).where(Evidence.finding_id == finding_id)).scalars())
    items = _items(rows)
    return {"finding_id": str(finding_id), "algo": MANIFEST_ALGO, "count": len(items), "items": items,
            "manifest_sha256": manifest_hash(items)}


def verify_manifest(db: Session, manifest: dict[str, Any]) -> dict[str, Any]:
    """Re-read a finding's evidence and compare it with a previously issued manifest.

    Returns ``{"ok": bool, "reason": str, "current": <manifest>}``. ``ok`` is false if any item's hash changed, an
    item was added or removed, or the top-level manifest hash no longer matches."""
    current = evidence_manifest(db, uuid.UUID(str(manifest["finding_id"])))
    if current["manifest_sha256"] == manifest.get("manifest_sha256"):
        return {"ok": True, "reason": "manifest matches", "current": current}
    old = {i["sha256"] for i in manifest.get("items", [])}
    new = {i["sha256"] for i in current["items"]}
    if old - new:
        reason = f"{len(old - new)} evidence item(s) removed or altered"
    elif new - old:
        reason = f"{len(new - old)} evidence item(s) added since the manifest was issued"
    else:
        reason = "manifest hash mismatch"
    return {"ok": False, "reason": reason, "current": current}
