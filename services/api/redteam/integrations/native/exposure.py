"""Sensitive file exposure: a short, fixed list of well-known paths. A finding is only raised when the
response *content* matches the file's signature, which eliminates soft-404 false positives. Evidence
keeps a masked excerpt only - secret values are never stored."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.net.control import AssessmentCancelled, BudgetExhausted, TargetRateLimited
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation


@dataclass(frozen=True)
class Probe:
    path: str
    type_key: str
    signature: re.Pattern[str]
    title: str


PROBES = (
    Probe(".git/HEAD", "exposed_git_repository", re.compile(r"^ref: refs/heads/\S+\s*$|^[0-9a-f]{40}\s*$"),
          "Git repository metadata exposed"),
    Probe(".git/config", "exposed_git_repository", re.compile(r"\[core\]"), "Git repository metadata exposed"),
    Probe(".env", "exposed_env_file", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$"),
          "Environment configuration file exposed"),
    Probe(".env.production", "exposed_env_file", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$"),
          "Environment configuration file exposed"),
    Probe("backup.sql", "exposed_backup_file", re.compile(r"(?i)(CREATE TABLE|INSERT INTO|PostgreSQL database dump)"),
          "Backup or dump file exposed"),
    Probe("db.sql", "exposed_backup_file", re.compile(r"(?i)(CREATE TABLE|INSERT INTO)"), "Backup or dump file exposed"),
    Probe("server-status", "exposed_server_status", re.compile(r"Apache Server Status"), "Server status page exposed"),
    Probe("uploads/", "directory_listing", re.compile(r"(?i)<title>Index of /|Directory listing for"),
          "Directory listing enabled"),
)


def _mask(text: str) -> str:
    """Keep structure (keys, first chars) and mask values."""
    lines = []
    for line in text.splitlines()[:15]:
        if "=" in line and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
            k, _, v = line.partition("=")
            lines.append(f"{k}={'*' * min(len(v), 8) if v else ''}")
        else:
            lines.append(re.sub(r"(?<=.{12}).", "*", line[:60]))
    return "\n".join(lines)


class ExposureEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-exposure", display_name="Sensitive file exposure checker", categories=("web.exposure",),
        target_types=("web_application", "api"), modes=(Mode.safe_active,), timeout_seconds=300,
        documentation=f"Requests {len(PROBES)} well-known sensitive paths with GET and validates content "
                      "signatures. Excerpts are masked before they are stored.",
    )

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        result = ToolResult()
        base = request.target.rstrip("/") + "/"
        with ctx.http() as http:
            try:
                baseline = http.get(urljoin(base, "rt-nonexistent-7f3a9c.txt"), follow_redirects=False)
                for probe in PROBES:
                    url = urljoin(base, probe.path)
                    try:
                        ex = http.get(url, follow_redirects=False)
                    except ScopeViolation as exc:
                        result.checks_not_run.append(f"{probe.path}: {exc.reason}")
                        continue
                    text = ex.text[:20000]
                    soft404 = baseline.status == 200 and ex.body == baseline.body
                    if ex.status == 200 and not soft404 and probe.signature.search(text):
                        evidence = ex.to_evidence(body_limit=0)
                        evidence["response"]["body_excerpt_masked"] = _mask(text)
                        result.findings.append(NormalizedFinding(
                            type_key=probe.type_key, title=probe.title, category="web.exposure",
                            asset_id=request.asset.get("id"), endpoint=url,
                            description=f"`/{probe.path}` is publicly readable and its content matches the "
                                        "expected file signature.",
                            verification="validated", confidence="high",
                            evidence=[EvidenceItem("http_exchange", evidence)],
                            reproduction=[f"GET {url} without credentials",
                                          "Observe HTTP 200 and content matching the file format"],
                            dedupe_key=probe.path))
                    else:
                        result.checks_passed.append(f"/{probe.path} not exposed (HTTP {ex.status})")
            except (AssessmentCancelled, BudgetExhausted, TargetRateLimited) as exc:
                result.status = "partial"
                result.notes.append(f"stopped early: {exc}")
            result.stats = {"requests": http.request_count}
        return result
