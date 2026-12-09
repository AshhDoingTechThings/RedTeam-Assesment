"""The only HTTP client assessment code may use. Enforces scope on every hop, pins DNS to validated
addresses, rate-limits, honours Retry-After, consumes the request budget and stops on cancellation."""
from __future__ import annotations

import base64
import email.utils
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from redteam.config import get_settings
from redteam.net.control import AssessmentCancelled, RateController, RequestBudget, TargetRateLimited
from redteam.scope.guard import ScopeGuard, ScopeViolation
from redteam.security.redaction import redact_headers, redact_text


@dataclass(frozen=True)
class IdentityMaterial:
    """Decrypted test-identity credential. Lives only in scanner memory; never logged or sent to an LLM."""

    identity_id: str
    label: str
    auth_type: str  # none, bearer, cookie, header, basic
    secret: str = field(repr=False, default="")
    header_name: str = ""

    def apply(self, headers: dict[str, str]) -> None:
        if self.auth_type == "bearer":
            headers["Authorization"] = f"Bearer {self.secret}"
        elif self.auth_type == "cookie":
            headers["Cookie"] = self.secret
        elif self.auth_type == "header":
            headers[self.header_name or "X-API-Key"] = self.secret
        elif self.auth_type == "basic":
            headers["Authorization"] = "Basic " + base64.b64encode(self.secret.encode()).decode()

    @property
    def secret_values(self) -> tuple[str, ...]:
        return (self.secret,) if self.secret else ()


ANONYMOUS = IdentityMaterial(identity_id="anonymous", label="anonymous", auth_type="none")


@dataclass
class HttpExchange:
    method: str
    url: str
    final_url: str
    status: int
    request_headers: dict[str, str]
    response_headers: list[tuple[str, str]]
    body: bytes
    elapsed_ms: int
    identity: str
    redirects: list[str]
    truncated: bool
    timestamp: str

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.response_headers:
            if k.lower() == name:
                return v
        return None

    def headers_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.response_headers if k.lower() == name]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        import json

        return json.loads(self.body)

    def to_evidence(self, *, keep: tuple[str, ...] = (), body_limit: int = 2048,
                    secrets: tuple[str, ...] = ()) -> dict[str, Any]:
        """Minimal, redacted representation suitable for evidence storage."""
        body = self.text[:body_limit]
        for s in secrets:
            if s:
                body = body.replace(s, "[REDACTED]")
        resp_headers: dict[str, str] = {}
        for k, v in self.response_headers:
            resp_headers[k] = (resp_headers[k] + "\n" + v) if k in resp_headers else v
        return {
            "timestamp": self.timestamp,
            "identity": self.identity,
            "request": {"method": self.method, "url": redact_text(self.url, keep=keep),
                        "headers": redact_headers(self.request_headers)},
            "response": {"status": self.status, "headers": redact_headers(resp_headers),
                         "body_excerpt": redact_text(body, keep=keep),
                         "body_truncated": self.truncated or len(self.text) > body_limit},
            "redirects": [redact_text(r, keep=keep) for r in self.redirects],
            "elapsed_ms": self.elapsed_ms,
        }


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(value)
            return max(0.0, (dt - datetime.now(UTC)).total_seconds())
        except (TypeError, ValueError):
            return None


class ScopedHttpClient:
    def __init__(self, guard: ScopeGuard, *, budget: RequestBudget, rate: RateController,
                 cancel_check: Callable[[], bool], timeout: float = 15.0, max_body_bytes: int = 2 * 1024 * 1024,
                 max_retries: int = 3, transport: httpx.BaseTransport | None = None):
        self.guard = guard
        self.budget = budget
        self.rate = rate
        self.cancel_check = cancel_check
        self.timeout = timeout
        self.max_body_bytes = max_body_bytes
        self.max_retries = max_retries
        self.request_count = 0
        self.exchanges: list[HttpExchange] = []
        self._client = httpx.Client(timeout=timeout, follow_redirects=False, verify=True, transport=transport,
                                    trust_env=False)  # never route through ambient proxies

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ScopedHttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _send_once(self, method: str, url: str, headers: dict[str, str], content: bytes | None) -> httpx.Response:
        if self.cancel_check():
            raise AssessmentCancelled("assessment cancelled")
        resolved = self.guard.check_url(url)
        assert resolved is not None
        parts = urlsplit(url)
        ip = resolved.pinned
        ip_host = f"[{ip}]" if ":" in ip else ip
        netloc = ip_host + (f":{parts.port}" if parts.port else "")
        pinned_url = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
        req_headers = dict(headers)
        host_header = parts.hostname or ""
        if parts.port:
            host_header += f":{parts.port}"
        req_headers["Host"] = host_header
        extensions = {"sni_hostname": parts.hostname} if parts.scheme == "https" else {}
        self.budget.consume()
        self.rate.acquire()
        try:
            self.request_count += 1
            req = self._client.build_request(method, pinned_url, headers=req_headers, content=content,
                                             extensions=extensions)
            resp = self._client.send(req, stream=True)
            try:
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= self.max_body_bytes:
                        break
                resp._content = b"".join(chunks)[: self.max_body_bytes]  # type: ignore[attr-defined]
                resp.extensions["rt_truncated"] = total >= self.max_body_bytes
            finally:
                resp.close()
            return resp
        finally:
            self.rate.release()

    def request(self, method: str, url: str, *, identity: IdentityMaterial = ANONYMOUS,
                headers: dict[str, str] | None = None, content: bytes | None = None,
                follow_redirects: bool = True, max_redirects: int = 5) -> HttpExchange:
        method = method.upper()
        base_headers = {"User-Agent": get_settings().outbound_user_agent, "Accept": "*/*"}
        base_headers.update(headers or {})
        identity.apply(base_headers)
        redirects: list[str] = []
        current = url
        started = time.monotonic()
        attempt = 0
        while True:
            resp = self._send_once(method, current, base_headers, content)
            if resp.status_code in (429, 503):
                self.rate.on_throttled()
                attempt += 1
                if attempt > self.max_retries:
                    raise TargetRateLimited(f"target answered {resp.status_code} after {self.max_retries} retries")
                self.rate.backoff(attempt, _parse_retry_after(resp.headers.get("retry-after")))
                continue
            self.rate.on_success()
            if follow_redirects and resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                if len(redirects) >= max_redirects:
                    break
                nxt = urljoin(current, resp.headers["location"])
                try:
                    self.guard.check_url(nxt, resolve=False)
                except ScopeViolation as exc:
                    # Do not follow redirects leaving scope; record where it pointed.
                    redirects.append(f"BLOCKED -> {nxt} ({exc.reason})")
                    break
                redirects.append(nxt)
                if urlsplit(nxt).netloc != urlsplit(current).netloc:
                    # Never forward credentials to a different host, even an in-scope one.
                    for h in ("Authorization", "Cookie"):
                        base_headers.pop(h, None)
                current = nxt
                if resp.status_code == 303:
                    method, content = "GET", None
                continue
            break
        exchange = HttpExchange(
            method=method, url=url, final_url=current, status=resp.status_code,
            request_headers={k: v for k, v in base_headers.items() if k.lower() != "host"},
            response_headers=list(resp.headers.multi_items()), body=resp.content,
            elapsed_ms=int((time.monotonic() - started) * 1000), identity=identity.label,
            redirects=redirects, truncated=bool(resp.extensions.get("rt_truncated")),
            timestamp=datetime.now(UTC).isoformat(),
        )
        self.exchanges.append(exchange)
        return exchange

    def get(self, url: str, **kw: Any) -> HttpExchange:
        return self.request("GET", url, **kw)
