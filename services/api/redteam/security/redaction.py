"""Secret and personal-data redaction applied to logs, evidence, audit details and anything shown to an LLM."""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "api-key",
    "x-amz-security-token",
}

SENSITIVE_KEY_RE = re.compile(
    r"^(.*[_\-.])?(pass(word|wd)?|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|"
    r"api[_-]?key|apikey|credentials?|private[_-]?key|session[_-]?(id|token)?|cookie|"
    r"signature|ssn|social[_-]?security(_number)?|card[_-]?number|cvv|iban|dsn)([_\-.].*)?$",
    re.IGNORECASE,
)

_VALUE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)bearer\s+[a-z0-9\-._~+/]+=*"), "Bearer " + REDACTED),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]+@"), r"\1://[REDACTED]@"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*[^\s&\"',;]+"), r"\1=" + REDACTED),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_NUMBER]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
]


def redact_text(text: str, *, keep: tuple[str, ...] = ()) -> str:
    """Mask secrets and common personal data. ``keep`` lists literal strings (e.g. canary markers) that
    must survive redaction so evidence remains verifiable."""
    if not text:
        return text
    placeholders: dict[str, str] = {}
    for i, k in enumerate(keep):
        if k and k in text:
            ph = f"__RTKEEP{i}__"
            placeholders[ph] = k
            text = text.replace(k, ph)
    for pattern, repl in _VALUE_PATTERNS:
        text = pattern.sub(repl, text)
    for ph, k in placeholders.items():
        text = text.replace(ph, k)
    return text


def redact_headers(headers: dict[str, str] | Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in dict(headers).items():
        if k.lower() in SENSITIVE_HEADERS:
            if k.lower() == "set-cookie":
                # Keep cookie name and attributes (needed to evidence missing flags), drop the value.
                name, _, rest = str(v).partition("=")
                _, _, attrs = rest.partition(";")
                out[k] = f"{name}={REDACTED};{attrs}" if attrs else f"{name}={REDACTED}"
            else:
                out[k] = REDACTED
        else:
            out[k] = redact_text(str(v))
    return out


def redact_obj(obj: Any, *, keep: tuple[str, ...] = (), depth: int = 0) -> Any:
    if depth > 20:
        return REDACTED
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            if isinstance(k, str) and SENSITIVE_KEY_RE.search(k) and not isinstance(v, (dict, list)):
                result[k] = REDACTED if v not in (None, "", False) else v
            else:
                result[k] = redact_obj(v, keep=keep, depth=depth + 1)
        return result
    if isinstance(obj, list):
        return [redact_obj(v, keep=keep, depth=depth + 1) for v in obj[:200]]
    if isinstance(obj, str):
        return redact_text(obj, keep=keep)
    return obj
