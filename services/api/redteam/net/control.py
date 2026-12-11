"""Execution control shared by the control plane and scanner workers: cancellation flags, request budgets
and adaptive per-target rate limiting."""
from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from redteam.config import get_settings


class AssessmentCancelled(Exception):
    pass


class BudgetExhausted(Exception):
    pass


class TargetRateLimited(Exception):
    """The target keeps answering 429/503. We stop instead of pushing harder."""


class ControlChannel:
    """Cancellation flags. Redis-backed when available so scanner workers (which have no DB access) see
    an emergency stop within one request; in-process fallback for inline/test execution."""

    _local: set[str] = set()
    _lock = threading.Lock()

    def __init__(self) -> None:
        self._redis = None
        url = get_settings().redis_url
        if url and get_settings().execution_mode == "celery":
            import redis

            self._redis = redis.Redis.from_url(url, socket_timeout=2)

    def cancel(self, assessment_id: str) -> None:
        with self._lock:
            self._local.add(str(assessment_id))
        if self._redis is not None:
            self._redis.set(f"rt:cancel:{assessment_id}", "1", ex=7 * 86400)

    def clear(self, assessment_id: str) -> None:
        with self._lock:
            self._local.discard(str(assessment_id))
        if self._redis is not None:
            self._redis.delete(f"rt:cancel:{assessment_id}")

    def is_cancelled(self, assessment_id: str) -> bool:
        if str(assessment_id) in self._local:
            return True
        if self._redis is not None:
            try:
                return bool(self._redis.exists(f"rt:cancel:{assessment_id}"))
            except Exception:
                return True  # cannot confirm the run may continue -> stop
        return False


@dataclass
class RequestBudget:
    limit: int
    used: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def consume(self, n: int = 1) -> None:
        with self._lock:
            if self.used + n > self.limit:
                raise BudgetExhausted(f"request budget of {self.limit} exhausted")
            self.used += n

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)


class RateController:
    """Token bucket per target with AIMD adaptation: halves the rate on 429/503, recovers slowly on success.
    Also caps concurrent in-flight requests per target."""

    def __init__(self, rps: float, concurrency: int, *, sleep: Callable[[float], None] = time.sleep,
                 cancel_check: Callable[[], bool] | None = None, shared_key: str | None = None):
        """``shared_key`` (normally the target host) makes the rate and any 429 cooldown apply across every
        worker process scanning that target, through Redis (see redteam.coord)."""
        self.shared_key = shared_key
        self.max_rps = max(0.1, float(rps))
        self.rps = self.max_rps
        self._sem = threading.BoundedSemaphore(max(1, concurrency))
        self._lock = threading.Lock()
        self._next = 0.0
        self._sleep = sleep
        self._cancel_check = cancel_check or (lambda: False)
        self.throttle_events = 0

    def _interruptible_sleep(self, seconds: float) -> None:
        remaining = seconds
        while remaining > 0:
            if self._cancel_check():
                raise AssessmentCancelled("assessment cancelled")
            step = min(0.5, remaining)
            self._sleep(step)
            remaining -= step
        if self._cancel_check():
            raise AssessmentCancelled("assessment cancelled")

    def acquire(self) -> None:
        self._sem.acquire()
        try:
            with self._lock:
                now = time.monotonic()
                wait = max(0.0, self._next - now)
                self._next = max(now, self._next) + 1.0 / self.rps
            if wait:
                self._interruptible_sleep(wait)
            if self.shared_key:
                self._shared_gate()
        except BaseException:
            self._sem.release()
            raise

    def _shared_gate(self) -> None:
        from redteam.coord import cooldowns, limiter

        while True:
            pause = cooldowns.remaining(f"target:{self.shared_key}")
            if pause > 0:
                self._interruptible_sleep(min(pause, 30.0))
                continue
            if limiter.hit(f"target:{self.shared_key}", max(1, math.ceil(self.max_rps)), 1.0):
                return
            self._interruptible_sleep(0.2)

    def release(self) -> None:
        self._sem.release()

    def on_throttled(self) -> None:
        with self._lock:
            self.throttle_events += 1
            self.rps = max(0.1, self.rps / 2)

    def on_success(self) -> None:
        with self._lock:
            self.rps = min(self.max_rps, self.rps + 0.05)

    def backoff(self, attempt: int, retry_after: float | None) -> None:
        delay = retry_after if retry_after is not None else min(60.0, 2.0 ** attempt)
        if self.shared_key:
            from redteam.coord import cooldowns

            cooldowns.set(f"target:{self.shared_key}", min(delay, 120.0))
        self._interruptible_sleep(min(delay, 120.0))
