"""Shared coordination through Redis: rate limits, replay protection, target leases and cooldowns must hold
across processes. Requires a Redis server: RT_TEST_REDIS_URL (default redis://localhost:6379/14). Skipped when
Redis is unreachable. Only keys under the ``rt:`` prefix are touched."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from contextlib import closing

import httpx
import pytest

REDIS_URL = os.environ.get("RT_TEST_REDIS_URL", "redis://localhost:6379/14")


def _redis_or_skip():
    redis = pytest.importorskip("redis")
    try:
        r = redis.Redis.from_url(REDIS_URL, socket_timeout=1)
        r.ping()
    except Exception:
        pytest.skip(f"Redis not reachable at {REDIS_URL}")
    for k in r.scan_iter("rt:*"):
        r.delete(k)
    return r


@pytest.fixture
def shared_redis(monkeypatch):
    r = _redis_or_skip()
    from redteam import coord
    from redteam.config import get_settings

    monkeypatch.setattr(get_settings(), "redis_url", REDIS_URL)
    coord.get_redis.cache_clear()
    yield r
    for k in r.scan_iter("rt:*"):
        r.delete(k)
    monkeypatch.setattr(get_settings(), "redis_url", "")
    coord.get_redis.cache_clear()


def test_independent_limiters_share_one_budget(shared_redis) -> None:
    from redteam.coord import RateLimiter

    a, b = RateLimiter(), RateLimiter()  # as two API replicas would hold
    results = [(a if i % 2 else b).check("api:203.0.113.7", 10, 60) for i in range(16)]
    assert sum(d.allowed for d in results) == 10
    denied = [d for d in results if not d.allowed]
    assert all(1 <= d.retry_after <= 60 for d in denied)
    assert RateLimiter().check("api:198.51.100.1", 10, 60).allowed  # other keys unaffected


def test_replay_guard_is_shared(shared_redis) -> None:
    from redteam.coord import ReplayGuard

    exp = time.time() + 300
    assert ReplayGuard().claim("job-1:nonce", exp)
    assert not ReplayGuard().claim("job-1:nonce", exp)  # a second worker sees the claim
    assert ReplayGuard().claim("job-2:nonce", exp)


def test_target_leases_cap_concurrency_across_workers(shared_redis) -> None:
    from redteam.coord import TargetLeases

    w1, w2, w3 = TargetLeases(), TargetLeases(), TargetLeases()
    t1 = w1.acquire("app.example.test", 2, ttl=60)
    t2 = w2.acquire("app.example.test", 2, ttl=60)
    assert t1 and t2
    assert w3.acquire("app.example.test", 2, ttl=60) is None
    w1.release("app.example.test", t1)
    assert w3.acquire("app.example.test", 2, ttl=60)
    assert TargetLeases().acquire("other.example.test", 1, ttl=1)
    time.sleep(1.2)  # expired leases (crashed worker) are reclaimed
    assert TargetLeases().acquire("other.example.test", 1, ttl=1)


def test_cooldown_from_one_worker_slows_the_others(shared_redis) -> None:
    from redteam.coord import Cooldowns
    from redteam.net.control import RateController

    sleeps: list[float] = []
    throttled = RateController(10, 1, shared_key="app.example.test")
    throttled._interruptible_sleep = lambda s: None  # the worker that received the 429 just records the cooldown
    throttled.backoff(0, 3.0)
    assert Cooldowns().remaining("target:app.example.test") > 2
    other = RateController(10, 1, shared_key="app.example.test")

    def fake_sleep(s: float) -> None:
        sleeps.append(s)
        shared_redis.delete("rt:cool:target:app.example.test")  # cooldown elapses after the first pause

    other._interruptible_sleep = fake_sleep
    other.acquire()
    other.release()
    assert sleeps and sleeps[0] > 2


def test_shared_target_rate_spans_workers(shared_redis) -> None:
    from redteam.net.control import RateController

    waits: list[float] = []
    workers = [RateController(3, 3, shared_key="rate.example.test") for _ in range(3)]
    for w in workers:
        w._interruptible_sleep = waits.append
        w._next = 0.0
    granted = 0
    start = time.monotonic()
    while granted < 6 and time.monotonic() - start < 5:
        for w in workers:
            w.acquire()
            w.release()
            granted += 1
    # 3 workers x unlimited local rate, but the shared budget is 3 req/s: the gate must have paused them.
    assert sum(1 for s in waits if s == 0.2) > 0


def _free_port() -> int:
    with closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_two_api_processes_enforce_one_limit(shared_redis) -> None:
    """Spawn two real API servers on separate ports sharing Redis; alternate requests between them."""
    env = {**os.environ, "RT_REDIS_URL": REDIS_URL, "RT_API_RATE_LIMIT_PER_MINUTE": "12",
           "RT_ENVIRONMENT": "test", "RT_EXECUTION_MODE": "sync"}
    ports = [_free_port(), _free_port()]
    procs = [subprocess.Popen([sys.executable, "-m", "redteam.cli", "api", "--port", str(p)], env=env,  # noqa: S603
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p in ports]
    try:
        for p in ports:
            for _ in range(100):
                try:
                    if httpx.get(f"http://127.0.0.1:{p}/healthz", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.2)
            else:
                pytest.fail(f"API on port {p} did not start")
        codes, retry_after = [], []
        for i in range(20):
            r = httpx.get(f"http://127.0.0.1:{ports[i % 2]}/api/v1/catalog/categories", timeout=5)
            codes.append(r.status_code)
            if r.status_code == 429:
                retry_after.append(int(r.headers["Retry-After"]))
        # 12 requests fit the shared per-IP budget (they are rejected as unauthenticated with 401); the rest are 429
        # no matter which instance receives them. Two independent in-process limiters would have allowed 20.
        assert codes.count(429) == 8, codes
        assert all(c == 401 for c in codes[:12]), codes
        assert all(1 <= s <= 60 for s in retry_after)
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            proc.wait(timeout=10)
