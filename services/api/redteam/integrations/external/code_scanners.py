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


class SemgrepAdapter(CliAdapter):
    binary = "semgrep"
    metadata = ToolMetadata(
        name="semgrep", display_name="Semgrep", categories=("code.sast",), target_types=("repository",),
        modes=(Mode.passive,), timeout_seconds=1200, builtin=False, output_format="json",
        limits=ResourceLimits(cpu_seconds=1200, memory_mb=4096),
        documentation="Runs `semgrep scan --json --metrics=off` with the configured rulesets "
                      "(default: p/owasp-top-ten, p/secrets). Matched source lines are not copied into evidence.",
        install_hint="pip install semgrep (pinned in infrastructure/docker/scanner.Dockerfile).",
    )

    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        configs = request.params.get("rulesets", ["p/owasp-top-ten"])
        with RepositoryStage(request, ctx) as path:
            argv = [self.binary, "scan", "--json", "--metrics=off", "--disable-version-check", "--timeout", "30"]
            for c in configs:
                argv += ["--config", str(c)]
            argv.append(path)
            res = self.execute(argv, request, ctx, env={"SEMGREP_SEND_METRICS": "off"})
            if res.exit_code not in (0, 1):
                return ToolResult(status="failed", error=res.stderr.decode(errors="replace")[:500],
                                  raw_output=res.stdout)
            findings, errors = parse_semgrep(res.stdout, path, request.asset.get("id"))
        return ToolResult(findings=findings, notes=errors, raw_output=res.stdout,
                          stats={"results": len(findings), "duration_s": round(res.duration_s, 1)})


# ---------------------------------------------------------------- Trivy
def parse_trivy(raw: bytes, asset_id: str | None) -> list[NormalizedFinding]:
    data = json.loads(raw or b"{}")
    out: list[NormalizedFinding] = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities", []) or []:
            vector = None
            for src in (v.get("CVSS") or {}).values():
                if isinstance(src, dict) and str(src.get("V3Vector", "")).startswith("CVSS:3"):
                    vector = src["V3Vector"]
                    break
            fixed = v.get("FixedVersion") or ""
            out.append(NormalizedFinding(
                type_key="vulnerable_dependency",
                title=f"{v.get('VulnerabilityID')} in {v.get('PkgName')} {v.get('InstalledVersion')}",
                category="code.dependencies", asset_id=asset_id, endpoint=target, component=str(v.get("PkgName")),
                description=str(v.get("Title") or v.get("Description") or "")[:1500], verification="validated",
                confidence="high", severity=SEV_MAP.get(str(v.get("Severity", "")).upper(), "low"),
                cvss_vector=vector, cwe=(v.get("CweIDs") or [None])[0],
                references=[u for u in [v.get("PrimaryURL")] if u],
                remediation=(f"Upgrade {v.get('PkgName')} to {fixed} or later." if fixed else
                             "No fixed version published; evaluate mitigations or replace the component."),
                evidence=[EvidenceItem("tool_output", {"id": v.get("VulnerabilityID"), "package": v.get("PkgName"),
                                                       "installed": v.get("InstalledVersion"), "fixed": fixed,
                                                       "target": target})],
                reproduction=[f"trivy fs {target}"], dedupe_key=f"{v.get('VulnerabilityID')}:{v.get('PkgName')}:{target}"))
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status") == "PASS":
                continue
            out.append(NormalizedFinding(
                type_key="iac_misconfiguration", title=f"{m.get('ID')}: {m.get('Title')}",
                category="code.dependencies", asset_id=asset_id, endpoint=target, component=target,
                description=str(m.get("Message") or m.get("Description") or "")[:1500], verification="validated",
                confidence="medium", severity=SEV_MAP.get(str(m.get("Severity", "")).upper(), "low"),
                references=[u for u in [m.get("PrimaryURL")] if u], remediation=m.get("Resolution") or None,
                evidence=[EvidenceItem("tool_output", {"id": m.get("ID"), "target": target})],
                reproduction=[f"trivy config {target}"], dedupe_key=f"{m.get('ID')}:{target}"))
    return out


class TrivyAdapter(CliAdapter):
    binary = "trivy"
    version_args = ("--version",)
    metadata = ToolMetadata(
        name="trivy", display_name="Trivy", categories=("code.dependencies",), target_types=("repository",),
        modes=(Mode.passive,), timeout_seconds=1200, builtin=False, output_format="json",
        limits=ResourceLimits(cpu_seconds=1200, memory_mb=4096),
        documentation="Runs `trivy fs --format json --scanners vuln,misconfig`. The vulnerability DB is "
                      "pre-fetched into the scanner image cache; set params.offline=true to skip updates.",
        install_hint="https://aquasecurity.github.io/trivy (pinned in scanner.Dockerfile).",
    )

    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        with RepositoryStage(request, ctx) as path:
            argv = [self.binary, "fs", "--format", "json", "--scanners", "vuln,misconfig", "--quiet", "--exit-code",
                    "0"]
            if request.params.get("offline"):
                argv += ["--skip-db-update", "--offline-scan"]
            argv.append(path)
            res = self.execute(argv, request, ctx)
            if res.exit_code != 0:
                return ToolResult(status="failed", error=res.stderr.decode(errors="replace")[:500])
            findings = parse_trivy(res.stdout, request.asset.get("id"))
        return ToolResult(findings=findings, raw_output=res.stdout, stats={"results": len(findings)})


# ---------------------------------------------------------------- Gitleaks
def parse_gitleaks(raw: bytes, root: str, asset_id: str | None) -> list[NormalizedFinding]:
    data = json.loads(raw or b"[]") if raw and raw.strip() else []
    out = []
    for leak in data[:1000]:
        path = _rel(str(leak.get("File", "")), root)
        line = leak.get("StartLine", 0)
        commit = str(leak.get("Commit", ""))[:12]
        out.append(NormalizedFinding(
            type_key="secret_in_repository", title=f"{leak.get('Description') or leak.get('RuleID')} in {path}",
            category="code.secrets", asset_id=asset_id, endpoint=f"{path}:{line}", component=path,
            description=f"Gitleaks rule `{leak.get('RuleID')}` matched in {path} line {line}"
                        + (f" (commit {commit})" if commit else "") + ". The secret value is not stored.",
            verification="validated", confidence="medium",
            # Deliberately drop Secret/Match fields: never persist credential material, even redacted.
            evidence=[EvidenceItem("tool_output", {"rule": leak.get("RuleID"), "file": path, "line": line,
                                                   "commit": commit, "entropy": leak.get("Entropy"),
                                                   "fingerprint": str(leak.get("Fingerprint", ""))[:120]})],
            reproduction=["gitleaks detect --source . --redact", f"Inspect {path}:{line}"],
            dedupe_key=f"{leak.get('RuleID')}:{path}:{line}"))
    return out


class GitleaksAdapter(CliAdapter):
    binary = "gitleaks"
    version_args = ("version",)
    metadata = ToolMetadata(
        name="gitleaks", display_name="Gitleaks", categories=("code.secrets",), target_types=("repository",),
        modes=(Mode.passive,), timeout_seconds=900, builtin=False, output_format="json",
        documentation="Runs `gitleaks detect --redact --report-format json`. Secret values are dropped by the "
                      "normalizer before anything is stored.",
        install_hint="brew install gitleaks / https://github.com/gitleaks/gitleaks/releases (pinned in "
                     "scanner.Dockerfile).",
    )

    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        with RepositoryStage(request, ctx) as path:
            argv = [self.binary, "detect", "--source", path, "--report-format", "json", "--report-path",
                    "/dev/stdout", "--redact", "--no-banner", "--exit-code", "0", "--log-level", "error"]
            if not os.path.isdir(os.path.join(path, ".git")):
                argv.append("--no-git")
            res = self.execute(argv, request, ctx)
            if res.exit_code != 0:
                return ToolResult(status="failed", error=res.stderr.decode(errors="replace")[:500])
            findings = parse_gitleaks(res.stdout, path, request.asset.get("id"))
        # raw output is not retained: even redacted reports contain match context
        return ToolResult(findings=findings, stats={"results": len(findings)})
