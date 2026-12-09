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
