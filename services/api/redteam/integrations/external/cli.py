"""Shared machinery for CLI scanners (Semgrep, Trivy, Gitleaks, Nuclei): repository staging, sandboxed
execution, raw-output capture and graceful 'not installed' handling."""
from __future__ import annotations

import abc
import os
import shutil
import tempfile
from urllib.parse import urlsplit

from redteam.config import get_settings
from redteam.integrations.base import HealthStatus, ToolAdapter, ToolContext, ToolRequest, ToolResult
from redteam.integrations.executor import (
    ExecutionError,
    ExecutionTimeout,
    ProcessResult,
    binary_version,
    run_sandboxed,
)
from redteam.net.control import AssessmentCancelled
from redteam.scope.guard import ScopeViolation

REPO_ROOT_ENV = "RT_REPOSITORY_ROOT"  # where authorized repositories are mounted read-only in scanner workers


class CliAdapter(ToolAdapter, abc.ABC):
    binary: str
    version_args: tuple[str, ...] = ("--version",)
    extra_allowed: tuple[str, ...] = ()

    @property
    def allowed(self) -> tuple[str, ...]:
        return (self.binary, *self.extra_allowed)

    def health_check(self) -> HealthStatus:
        if shutil.which(self.binary) is None:
            return HealthStatus(available=False, status="not_installed",
                                detail=f"`{self.binary}` not found on PATH. {self.metadata.install_hint}")
        ok, version = binary_version(self.binary, self.version_args, self.allowed)
        return HealthStatus(available=ok, version=version, status="ready" if ok else "error",
                            detail="" if ok else version)

    def execute(self, argv: list[str], request: ToolRequest, ctx: ToolContext, *, workdir: str | None = None,
                env: dict[str, str] | None = None) -> ProcessResult:
        return run_sandboxed(argv, allowed_names=self.allowed, limits=self.metadata.limits,
                             timeout_s=self.metadata.timeout_seconds, cancel_check=ctx.cancel_check,
                             extra_env=env, workdir=workdir,
                             max_output_bytes=get_settings().max_tool_output_bytes)

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        health = self.health_check()
        if not health.available:
            return ToolResult(status="failed", error=f"{self.metadata.display_name} unavailable: {health.detail}")
        try:
            result = self.scan(request, ctx)
            result.tool_version = result.tool_version or health.version
            return result
        except AssessmentCancelled:
            return ToolResult(status="cancelled", error="cancelled", tool_version=health.version)
        except ExecutionTimeout as exc:
            return ToolResult(status="failed", error=str(exc), tool_version=health.version)
        except (ExecutionError, ScopeViolation) as exc:
            return ToolResult(status="failed", error=str(exc), tool_version=health.version)

    @abc.abstractmethod
    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult: ...
