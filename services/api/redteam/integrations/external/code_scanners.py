"""Semgrep (SAST), Trivy (dependencies/IaC) and Gitleaks (secrets) adapters with JSON parsers and
normalizers. Parsers are pure functions so they are unit-tested against recorded tool output formats."""
from __future__ import annotations

import json
import os

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    ResourceLimits,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.integrations.external.cli import CliAdapter, RepositoryStage
from redteam.policy.catalog import Mode

SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "CRITICAL": "critical", "HIGH": "high",
           "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "low", "NEGLIGIBLE": "info"}


def _rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root)
    except ValueError:
        return path


# ---------------------------------------------------------------- Semgrep
def parse_semgrep(raw: bytes, root: str, asset_id: str | None) -> tuple[list[NormalizedFinding], list[str]]:
    data = json.loads(raw or b"{}")
    findings = []
    for r in data.get("results", [])[:2000]:
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe")
        cwe_id = ""
        if isinstance(cwe, list) and cwe:
            cwe = cwe[0]
        if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
            cwe_id = cwe.split(":")[0].strip()
        path = _rel(r.get("path", ""), root)
        line = r.get("start", {}).get("line", 0)
        refs = [str(x) for x in (meta.get("owasp") or [])][:5] if isinstance(meta.get("owasp"), list) else []
        findings.append(NormalizedFinding(
            type_key="sast_issue", title=f"{r.get('check_id', 'semgrep')}: {str(extra.get('message', ''))[:120]}",
            category="code.sast", asset_id=asset_id, endpoint=f"{path}:{line}", component=path,
            description=str(extra.get("message", ""))[:2000], verification="suspected",
            confidence={"HIGH": "high", "MEDIUM": "medium"}.get(str(meta.get("confidence", "")).upper(), "low"),
            severity=SEV_MAP.get(str(extra.get("severity", "")).upper(), "low"), cwe=cwe_id or None,
            references=refs + [str(meta.get("source", ""))][:1],
            evidence=[EvidenceItem("tool_output", {"rule": r.get("check_id"), "path": path, "line": line,
                                                   "lines_excerpt": "[omitted - see repository]"})],
            reproduction=[f"semgrep --config <ruleset> {path}", f"Inspect {path}:{line}"],
            remediation=str(meta.get("fix") or "") or None, dedupe_key=f"{r.get('check_id')}:{path}:{line}"))
    errors = [str(e.get("message", ""))[:200] for e in data.get("errors", [])[:20]]
    return findings, errors
