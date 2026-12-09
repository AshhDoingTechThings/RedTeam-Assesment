"""AWS configuration audit through an owner-provided read-only role (SecurityAudit managed policy).

Uses only List/Get/Describe API calls. Requires the optional ``boto3`` dependency (``uv sync --extra cloud``);
the health check reports ``not_installed`` otherwise."""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from redteam.integrations.base import (
    EvidenceItem,
    HealthStatus,
    NormalizedFinding,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.policy.catalog import Mode

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 27017: "MongoDB",
               9200: "Elasticsearch"}
PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                   "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")
