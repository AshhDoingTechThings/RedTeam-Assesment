"""Builds the report data model (single source for JSON, HTML and PDF renderings)."""
from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.config import get_settings
from redteam.db.base import utcnow
from redteam.db.models import (
    AgentRun,
    AgentTask,
    Assessment,
    AttackSurfaceItem,
    Authorization,
    Evidence,
    Finding,
    Organization,
    Project,
    TaskStatus,
    User,
)
from redteam.orchestrator.graph import coverage_matrix, deterministic_summary
from redteam.policy.catalog import CATEGORIES
from redteam.services.authorization import verify_record

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

SECTION_CATEGORIES = {
    "authentication": ("auth.session", "auth.session_invalidation"),
    "authorization": ("authz.access_control",),
    "api": ("api.security",),
    "database": ("db.config_audit",),
    "data_exposure": ("data.exposure",),
    "infrastructure": ("web.headers", "web.cors", "web.exposure", "web.dast_passive", "web.dast_active",
                       "cloud.config_audit", "code.sast", "code.secrets", "code.dependencies"),
}

POSTURE = [(9.0, "Critical", "Immediate action required: confirmed, high-impact weaknesses are present."),
           (7.0, "Poor", "Significant weaknesses require prompt remediation."),
           (4.0, "Fair", "Moderate weaknesses; remediation should be scheduled."),
           (0.1, "Good", "Only low-impact weaknesses were identified in tested areas."),
           (0.0, "Strong", "No weaknesses were identified in the tested areas.")]
