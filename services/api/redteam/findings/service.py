"""Finding normalization, evidence verification gate, risk scoring, de-duplication and evidence storage."""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.db.base import utcnow
from redteam.db.models import (
    Assessment,
    Asset,
    Confidence,
    Evidence,
    ExposureClass,
    Finding,
    FindingStatus,
    FindingVerification,
    ScanRun,
    Severity,
)
from redteam.knowledge.catalog import get_type
from redteam.knowledge.cvss import base_score, severity_for
from redteam.security.crypto import canonical_json
from redteam.security.redaction import redact_obj
from redteam.storage.objects import get_store

VERIFICATION_RANK = {"unverified": 0, "suspected": 1, "validated": 2, "confirmed": 3}
CRITICALITY_FACTOR = {"low": 0.6, "medium": 0.8, "high": 1.0, "critical": 1.2}
VERIFICATION_FACTOR = {"confirmed": 1.0, "validated": 0.9, "suspected": 0.6, "unverified": 0.3}
SEVERITY_FLOOR = {"info": 0.0, "low": 2.0, "medium": 5.0, "high": 7.5, "critical": 9.5}


def _norm_endpoint(endpoint: str) -> str:
    head, sep, rest = endpoint.partition(" ")
    if not (sep and head.isalpha() and head.isupper()):
        head, rest = "", endpoint
    method = head
    if rest.startswith("http"):
        p = urlsplit(rest)
        rest = f"{p.scheme}://{p.netloc}{p.path or '/'}"
    return f"{method} {rest}".strip()


def _origin(endpoint: str) -> str:
    rest = endpoint.partition(" ")[2] if " " in endpoint and endpoint.split(" ", 1)[0].isupper() else endpoint
    p = urlsplit(rest)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else _norm_endpoint(endpoint)


def fingerprint(project_id: uuid.UUID, f: dict[str, Any]) -> str:
    """Stable identity of a finding across runs. Origin-scoped findings (site-wide configuration weaknesses) are
    keyed by scheme://host:port so the same missing header on ten pages is one finding with ten affected URLs."""
    where = _origin(f.get("endpoint", "")) if f.get("dedupe_scope") == "origin" else _norm_endpoint(f.get("endpoint", ""))
    key = "|".join([str(project_id), f["type_key"], str(f.get("asset_id") or ""), where, f.get("dedupe_key", "")])
    return hashlib.sha256(key.encode()).hexdigest()
