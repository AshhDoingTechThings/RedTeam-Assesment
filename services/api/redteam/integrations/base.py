"""Universal tool adapter contract. Every testing capability - built-in engines and external scanners -
is a ToolAdapter. Agents can only act through adapters, and adapters only receive a ToolContext whose
network access is already scope-enforced."""
from __future__ import annotations

import abc
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from redteam.net.control import RateController, RequestBudget
from redteam.net.http import IdentityMaterial, ScopedHttpClient
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeGuard


@dataclass(frozen=True)
class ResourceLimits:
    cpu_seconds: int = 600
    memory_mb: int = 1024
    max_output_mb: int = 20
    max_open_files: int = 512


@dataclass(frozen=True)
class ToolMetadata:
    name: str
    display_name: str
    categories: tuple[str, ...]
    target_types: tuple[str, ...]
    modes: tuple[Mode, ...]
    required_permissions: tuple[str, ...] = ("assessment:execute",)
    timeout_seconds: int = 600
    limits: ResourceLimits = ResourceLimits()
    builtin: bool = True
    output_format: str = "native"  # native, json, jsonl, sarif
    documentation: str = ""
    install_hint: str = ""


@dataclass
class HealthStatus:
    available: bool
    version: str = ""
    detail: str = ""
    status: str = "ready"  # ready, not_installed, misconfigured, error


@dataclass
class EvidenceItem:
    kind: str  # http_exchange, canary_check, tool_output, screenshot, config_snapshot
    data: dict[str, Any] | None = None
    blob: bytes | None = None
    content_type: str = "application/json"
    summary: dict[str, Any] = field(default_factory=dict)
