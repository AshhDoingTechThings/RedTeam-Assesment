"""Sensitive file exposure: a short, fixed list of well-known paths. A finding is only raised when the
response *content* matches the file's signature, which eliminates soft-404 false positives. Evidence
keeps a masked excerpt only - secret values are never stored."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.net.control import AssessmentCancelled, BudgetExhausted, TargetRateLimited
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation


@dataclass(frozen=True)
class Probe:
    path: str
    type_key: str
    signature: re.Pattern[str]
    title: str


PROBES = (
    Probe(".git/HEAD", "exposed_git_repository", re.compile(r"^ref: refs/heads/\S+\s*$|^[0-9a-f]{40}\s*$"),
          "Git repository metadata exposed"),
    Probe(".git/config", "exposed_git_repository", re.compile(r"\[core\]"), "Git repository metadata exposed"),
    Probe(".env", "exposed_env_file", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$"),
          "Environment configuration file exposed"),
    Probe(".env.production", "exposed_env_file", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$"),
          "Environment configuration file exposed"),
    Probe("backup.sql", "exposed_backup_file", re.compile(r"(?i)(CREATE TABLE|INSERT INTO|PostgreSQL database dump)"),
          "Backup or dump file exposed"),
    Probe("db.sql", "exposed_backup_file", re.compile(r"(?i)(CREATE TABLE|INSERT INTO)"), "Backup or dump file exposed"),
    Probe("server-status", "exposed_server_status", re.compile(r"Apache Server Status"), "Server status page exposed"),
    Probe("uploads/", "directory_listing", re.compile(r"(?i)<title>Index of /|Directory listing for"),
          "Directory listing enabled"),
)
