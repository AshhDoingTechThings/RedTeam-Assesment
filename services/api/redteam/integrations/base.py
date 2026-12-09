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


@dataclass
class NormalizedFinding:
    """Tool-agnostic finding. ``type_key`` maps to the knowledge catalog for CWE/CVSS/remediation defaults."""

    type_key: str
    title: str
    category: str
    asset_id: str | None
    endpoint: str
    description: str
    verification: str  # suspected / validated / confirmed / unverified
    confidence: str  # low / medium / high
    evidence: list[EvidenceItem] = field(default_factory=list)
    component: str = ""
    severity: str | None = None  # override catalog default (e.g. tool-reported severity)
    cvss_vector: str | None = None
    cwe: str | None = None
    references: list[str] = field(default_factory=list)
    exposure_class: str | None = None
    testing_identity: str = ""
    expected_permission: str = ""
    observed_permission: str = ""
    reproduction: list[str] = field(default_factory=list)
    remediation: str | None = None
    dedupe_key: str = ""  # stable discriminator inside (type_key, asset, endpoint)
    # "endpoint": one finding per URL/operation. "origin": a site-wide weakness (headers, CORS, cookies, banners)
    # that is one finding per scheme://host:port, with every affected URL recorded on it.
    dedupe_scope: str = "endpoint"


@dataclass
class SurfaceObservation:
    kind: str  # route, api_operation, technology, form, api_spec
    location: str
    method: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolResult:
    status: str = "succeeded"  # succeeded, failed, cancelled, blocked, partial
    findings: list[NormalizedFinding] = field(default_factory=list)
    surface: list[SurfaceObservation] = field(default_factory=list)
    artifacts: list[EvidenceItem] = field(default_factory=list)  # evidence not tied to a finding (screenshots)
    checks_passed: list[str] = field(default_factory=list)
    checks_not_run: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    raw_output: bytes | None = None
    error: str = ""
    tool_version: str = ""
