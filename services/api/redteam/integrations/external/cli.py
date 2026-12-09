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


class RepositoryStage:
    """Resolve a repository asset to a local directory: a path under RT_REPOSITORY_ROOT, or a shallow HTTPS
    clone whose host must be in the authorized scope."""

    def __init__(self, request: ToolRequest, ctx: ToolContext):
        self.request, self.ctx = request, ctx
        self.tmp: str | None = None

    def __enter__(self) -> str:
        ident = self.request.asset.get("identifier", "")
        if ident.startswith("https://"):
            host = urlsplit(ident).hostname or ""
            self.ctx.guard.check_url(ident)
            self.tmp = tempfile.mkdtemp(prefix="rt-repo-")
            dest = os.path.join(self.tmp, "src")
            res = run_sandboxed(["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "clone",
                                 "--depth", "1", "--no-tags", "--single-branch", ident, dest],
                                allowed_names=("git",), limits=self._limits(), timeout_s=300,
                                cancel_check=self.ctx.cancel_check, workdir=self.tmp,
                                extra_env={"GIT_TERMINAL_PROMPT": "0"})
            if res.exit_code != 0:
                raise ExecutionError(f"git clone from {host} failed: {res.stderr.decode(errors='replace')[:200]}")
            return dest
        root = os.path.realpath(os.environ.get(REPO_ROOT_ENV, os.getcwd()))
        path = os.path.realpath(ident if os.path.isabs(ident) else os.path.join(root, ident))
        if not (path == root or path.startswith(root + os.sep)):
            raise ScopeViolation(f"repository path must be under {REPO_ROOT_ENV}")
        if not os.path.isdir(path):
            raise ExecutionError("repository path does not exist in this worker")
        return path

    def _limits(self):
        from redteam.integrations.base import ResourceLimits

        return ResourceLimits(cpu_seconds=300, memory_mb=1024)

    def __exit__(self, *exc: object) -> None:
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
