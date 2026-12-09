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


def run_sandboxed(argv: list[str], *, allowed_names: Sequence[str], limits: ResourceLimits, timeout_s: int,
                  cancel_check: Callable[[], bool], extra_env: dict[str, str] | None = None,
                  workdir: str | None = None, max_output_bytes: int = 20 * 1024 * 1024,
                  stdin: bytes | None = None) -> ProcessResult:
    if not argv:
        raise ExecutionError("empty argv")
    binary = resolve_binary(argv[0], allowed_names)
    if binary is None:
        raise ExecutionError(f"{argv[0]} is not installed in this worker image")
    for a in argv:
        if "\x00" in a:
            raise ExecutionError("NUL byte in argument")
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env["HOME"] = workdir or tempfile.gettempdir()
    env.update(extra_env or {})
    own_dir = workdir is None
    cwd = workdir or tempfile.mkdtemp(prefix="rt-tool-")
    started = time.monotonic()
    proc = subprocess.Popen(  # noqa: S603 - argv list, allow-listed absolute binary, no shell
        [binary, *argv[1:]], cwd=cwd, env=env, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=_limits_preexec(limits),  # noqa: PLW1509 - see _limits_preexec
        start_new_session=True, close_fds=True,  # own process group so the whole tree can be killed
    )
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    truncated = {"v": False}

    def _reader(stream, sink: list[bytes], cap: int) -> None:
        size = 0
        for chunk in iter(lambda: stream.read(65536), b""):
            if size < cap:
                sink.append(chunk[: cap - size])
            else:
                truncated["v"] = True
            size += len(chunk)

    t_out = threading.Thread(target=_reader, args=(proc.stdout, out_chunks, max_output_bytes), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, err_chunks, 256 * 1024), daemon=True)
    t_out.start()
    t_err.start()
    if stdin:
        assert proc.stdin is not None
        proc.stdin.write(stdin)
        proc.stdin.close()

    def _kill() -> None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    try:
        while proc.poll() is None:
            if cancel_check():
                _kill()
                raise AssessmentCancelled("tool execution cancelled")
            if time.monotonic() - started > timeout_s:
                _kill()
                raise ExecutionTimeout(f"{os.path.basename(binary)} exceeded {timeout_s}s timeout")
            time.sleep(0.2)
    finally:
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        if own_dir:
            shutil.rmtree(cwd, ignore_errors=True)
    return ProcessResult(argv=[binary, *argv[1:]], exit_code=proc.returncode, stdout=b"".join(out_chunks),
                         stderr=b"".join(err_chunks), duration_s=time.monotonic() - started,
                         stdout_truncated=truncated["v"])


def binary_version(name: str, args: Sequence[str], allowed: Sequence[str], timeout_s: int = 20) -> tuple[bool, str]:
    try:
        res = run_sandboxed([name, *args], allowed_names=allowed, limits=ResourceLimits(cpu_seconds=30),
                            timeout_s=timeout_s, cancel_check=lambda: False)
    except ExecutionError as exc:
        return False, str(exc)
    text = (res.stdout or res.stderr).decode(errors="replace").strip().splitlines()
    return res.exit_code == 0, (text[0][:120] if text else "")
