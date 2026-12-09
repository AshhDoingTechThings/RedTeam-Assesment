"""Sandboxed process execution for external scanners.

Defence layers (outer to inner):
1. The scanner worker container: non-root, read-only rootfs, no Docker socket, dropped capabilities,
   CPU/memory quotas and an egress network policy that blocks private ranges (see infrastructure/).
2. This executor: allow-listed absolute binaries only, argv lists (never a shell), scrubbed environment,
   private temp working directory, rlimits, wall-clock timeout, output caps, process-group kill and
   cooperative cancellation.
"""
from __future__ import annotations

import contextlib
import os
import resource
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from redteam.integrations.base import ResourceLimits
from redteam.net.control import AssessmentCancelled

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")


class ExecutionError(Exception):
    pass


class ExecutionTimeout(ExecutionError):
    pass


@dataclass
class ProcessResult:
    argv: list[str]
    exit_code: int
    stdout: bytes
    stderr: bytes
    duration_s: float
    stdout_truncated: bool


def resolve_binary(name: str, allowed_names: Sequence[str]) -> str | None:
    if os.path.basename(name) not in allowed_names:
        raise ExecutionError(f"binary {name!r} is not on the adapter allow-list")
    path = shutil.which(name)
    return os.path.realpath(path) if path else None


def _limits_preexec(limits: ResourceLimits) -> Callable[[], None]:
    # Everything is computed in the parent: the child only performs setrlimit syscalls, never imports or allocates
    # much, which is what makes preexec_fn safe enough in a threaded parent (no import-lock deadlock).
    plan = [
        (resource.RLIMIT_CPU, limits.cpu_seconds),
        (resource.RLIMIT_NOFILE, limits.max_open_files),
        (resource.RLIMIT_FSIZE, limits.max_output_mb * 4 * 1024 * 1024),
        (resource.RLIMIT_CORE, 0),
        # RLIMIT_AS is not enforced on macOS; containers enforce memory via cgroups regardless.
        (resource.RLIMIT_AS, limits.memory_mb * 1024 * 1024),
    ]

    def _apply() -> None:  # runs in the child before exec
        for res, value in plan:
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(res, (value, value))

    return _apply
