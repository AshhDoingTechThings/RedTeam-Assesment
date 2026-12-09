"""Vulnerability knowledge base: defaults for CWE, CVSS v3.1 vector, OWASP references, business impact,
root cause and remediation for every finding type the platform can produce."""
from __future__ import annotations

from dataclasses import dataclass

NONE_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"


@dataclass(frozen=True)
class FindingType:
    key: str
    title: str
    cwe: str
    vector: str
    refs: tuple[str, ...]
    impact: str
    root_cause: str
    remediation: str
    severity_override: str | None = None  # for informational items whose CVSS is 0
