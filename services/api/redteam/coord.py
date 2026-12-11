"""Cross-process coordination on Redis: shared rate limits, job replay protection and per-target concurrency.

Every API replica and worker that points at the same Redis sees the same counters. When no Redis URL is
configured (single-process development and the test suite), an in-process implementation with identical
semantics is used; staging and production refuse to start the API without Redis (see ``require_redis``)."""
from __future__ import annotations

import math
import threading
import time
import uuid
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from redteam.config import get_settings


@lru_cache
def get_redis() -> Any | None:
    url = get_settings().redis_url
    if not url:
        return None
    import redis

    return redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2, health_check_interval=30)


def require_redis() -> None:
    s = get_settings()
    if s.environment in ("staging", "production") and not s.redis_url:
        raise RuntimeError("RT_REDIS_URL is required in staging/production: rate limits and job replay protection "
                           "must be shared across replicas")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    remaining: int
    retry_after: int  # seconds until the next request would be allowed (0 when allowed)


# Sliding-window log in a sorted set. Atomic: trim, count, conditionally add, expire.
_SLIDING_WINDOW = """
local key, now, window, limit, member = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count < limit then
  redis.call('ZADD', key, now, member)
  redis.call('PEXPIRE', key, math.ceil(window * 1000))
  return {1, limit - count - 1, 0}
end
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local wait = 0
if oldest[2] then wait = tonumber(oldest[2]) + window - now end
return {0, 0, tostring(wait)}
"""


class RateLimiter:
    """Sliding-window limiter. ``hit`` records one event for ``key`` if it fits in ``limit`` per ``window`` s."""

    prefix = "rt:rl:"

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._script: Any = None

    def check(self, key: str, limit: int, window: float) -> Decision:
        r = get_redis()
        if r is not None:
            if self._script is None:
                self._script = r.register_script(_SLIDING_WINDOW)
            now = time.time()
            allowed, remaining, wait = self._script(keys=[self.prefix + key],
                                                    args=[now, window, limit, f"{now}:{uuid.uuid4().hex}"])
            return Decision(bool(int(allowed)), int(remaining), max(1, math.ceil(float(wait))) if not int(allowed) else 0)
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if t > now - window]
            if len(hits) >= limit:
                self._hits[key] = hits
                return Decision(False, 0, max(1, math.ceil(hits[0] + window - now)))
            hits.append(now)
            self._hits[key] = hits
            return Decision(True, limit - len(hits), 0)

    def hit(self, key: str, limit: int, window: float) -> bool:
        return self.check(key, limit, window).allowed

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class ReplayGuard:
    """Claims single-use identifiers (scanner job ids) until they expire. A second claim is a replay."""

    prefix = "rt:job:"

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def claim(self, ident: str, expires_at: float) -> bool:
        ttl = max(1, math.ceil(expires_at - time.time()) + 60)
        r = get_redis()
        if r is not None:
            return bool(r.set(self.prefix + ident, "1", nx=True, ex=ttl))
        now = time.time()
        with self._lock:
            for k in [k for k, exp in self._seen.items() if exp < now]:
                del self._seen[k]
            if ident in self._seen:
                return False
            self._seen[ident] = now + ttl
            return True


# Per-target concurrency leases: at most N concurrent jobs against one target across all scanner workers.
_ACQUIRE = """
local key, now, ttl, limit, member = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
if redis.call('ZCARD', key) < limit then
  redis.call('ZADD', key, now + ttl, member)
  redis.call('EXPIRE', key, math.ceil(ttl) + 60)
  return 1
end
return 0
"""


class TargetLeases:
    prefix = "rt:lease:"

    def __init__(self) -> None:
        self._local: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()
        self._script: Any = None

    def acquire(self, target: str, limit: int, ttl: float) -> str | None:
        token = uuid.uuid4().hex
        r = get_redis()
        now = time.time()
        if r is not None:
            if self._script is None:
                self._script = r.register_script(_ACQUIRE)
            ok = self._script(keys=[self.prefix + target], args=[now, ttl, limit, token])
            return token if int(ok) else None
        with self._lock:
            leases = {k: v for k, v in self._local.get(target, {}).items() if v > now}
            if len(leases) >= limit:
                self._local[target] = leases
                return None
            leases[token] = now + ttl
            self._local[target] = leases
            return token

    def release(self, target: str, token: str) -> None:
        r = get_redis()
        if r is not None:
            r.zrem(self.prefix + target, token)
            return
        with self._lock:
            self._local.get(target, {}).pop(token, None)


class Cooldowns:
    """Shared "back off until" markers, set when a target answers 429/503 so every worker slows down together."""

    prefix = "rt:cool:"

    def __init__(self) -> None:
        self._local: dict[str, float] = {}
        self._lock = threading.Lock()

    def set(self, key: str, seconds: float) -> None:
        seconds = max(1.0, min(seconds, 600.0))
        r = get_redis()
        if r is not None:
            until = time.time() + seconds
            current = r.get(self.prefix + key)
            if current is None or float(current) < until:
                r.set(self.prefix + key, str(until), ex=math.ceil(seconds) + 1)
            return
        with self._lock:
            self._local[key] = max(self._local.get(key, 0.0), time.time() + seconds)

    def remaining(self, key: str) -> float:
        r = get_redis()
        if r is not None:
            v = r.get(self.prefix + key)
            return max(0.0, float(v) - time.time()) if v is not None else 0.0
        with self._lock:
            return max(0.0, self._local.get(key, 0.0) - time.time())


limiter = RateLimiter()
cooldowns = Cooldowns()
replay_guard = ReplayGuard()
target_leases = TargetLeases()
