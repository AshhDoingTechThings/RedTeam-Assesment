"""testssl.sh adapter: a thorough, non-intrusive TLS/SSL configuration assessment of an authorized endpoint.

testssl.sh opens its own TLS connections, so - like the ZAP/Nuclei adapters - the controls are applied around it:
the target host is scope-checked (with DNS resolution and SSRF guard) before launch, the scan is pinned to the
resolved address and the authorized port, and only the non-destructive checks run (no DoS/fuzz, no STARTTLS
downgrade attacks). Output is parsed from testssl's JSON into normalized, evidence-bearing findings. When the
binary is absent the adapter reports it honestly rather than fabricating a result."""
from __future__ import annotations

import json
import os
import tempfile
from urllib.parse import urlsplit

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    ResourceLimits,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.integrations.external.cli import CliAdapter
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

# testssl severities, strongest first. OK/INFO/WARN are not findings.
_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
# A testssl finding id -> the knowledge catalog type it maps to. Anything unmatched falls back by severity.
_ID_TYPES = {
    "cert_expirationStatus": "tls_certificate_expiring", "cert_notAfter": "tls_certificate_expiring",
    "cert_chain_of_trust": "tls_configuration_weakness", "cert_commonName": "tls_hostname_mismatch",
    "cert_subjectAltName": "tls_hostname_mismatch", "cert_trust": "tls_hostname_mismatch",
    "SSLv2": "tls_legacy_protocol", "SSLv3": "tls_legacy_protocol", "TLS1": "tls_legacy_protocol",
    "TLS1_1": "tls_legacy_protocol", "protocol_negotiated": "tls_legacy_protocol",
}
# Named protocol vulnerabilities testssl probes for.
_VULN_IDS = {"heartbleed", "CCS", "ticketbleed", "ROBOT", "secure_renego", "secure_client_renego", "CRIME_TLS",
             "BREACH", "POODLE_SSL", "fallback_SCSV", "SWEET32", "FREAK", "DROWN", "LOGJAM", "BEAST", "LUCKY13",
             "winshock", "RC4"}


def _type_for(fid: str, severity: str) -> str:
    if fid in _VULN_IDS:
        return "tls_known_vulnerability"
    if fid.startswith("cert_notAfter") or fid == "cert_expiration_status":
        return "tls_certificate_expiring"
    return _ID_TYPES.get(fid, "tls_configuration_weakness")


def parse_testssl(raw: bytes, asset_id: str | None, category: str, *, endpoint: str) -> list[NormalizedFinding]:
    try:
        rows = json.loads(raw or b"[]")
    except ValueError:
        return []
    if isinstance(rows, dict):  # some versions wrap results under "scanResult"
        rows = rows.get("scanResult") or []
        rows = [f for scan in rows for f in scan.get("vulnerabilities", []) + scan.get("protocols", [])] or rows
    out: list[NormalizedFinding] = []
    seen: set[str] = set()
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        sev = _SEV.get(str(r.get("severity", "")).upper())
        if not sev:
            continue
        fid = str(r.get("id", ""))[:120]
        if fid in seen:
            continue
        seen.add(fid)
        type_key = _type_for(fid, sev)
        cve = str(r.get("cve", "")).strip()
        finding_text = str(r.get("finding", ""))[:500]
        out.append(NormalizedFinding(
            type_key=type_key, title=f"{fid}: {finding_text}"[:200] or fid, category=category, asset_id=asset_id,
            endpoint=endpoint, component="tls",
            description=f"testssl.sh check `{fid}` reported {sev.upper()}: {finding_text}"
                        + (f" ({cve})" if cve else "") + ".",
            verification="validated", confidence="high" if sev in ("high", "critical") else "medium",
            severity=sev, cwe=(str(r.get("cwe", "")).split()[0].upper() or None) if r.get("cwe") else None,
            evidence=[EvidenceItem("tool_output", {"id": fid, "severity": sev, "finding": finding_text,
                                                   "cve": cve, "ip": str(r.get("ip", ""))[:100]})],
            references=[f"https://nvd.nist.gov/vuln/detail/{c}" for c in cve.split() if c.startswith("CVE-")][:5],
            reproduction=[f"testssl.sh --severity {sev.upper()} {endpoint}"],
            dedupe_key=f"testssl:{fid}", dedupe_scope="origin"))
    return out


class TestSSLAdapter(CliAdapter):
    binary = "testssl.sh"
    extra_allowed = ("testssl",)
    version_args = ("--version",)
    metadata = ToolMetadata(
        name="testssl", display_name="testssl.sh", categories=("public.tls",),
        target_types=("web_application", "api"), modes=(Mode.passive,), timeout_seconds=900, builtin=False,
        output_format="json", limits=ResourceLimits(cpu_seconds=900, memory_mb=1024),
        documentation="Runs `testssl.sh --jsonfile <out> --quiet --warnings batch --connect-timeout 10 "
                      "--openssl-timeout 10 --fast` against the scope-pinned host:port. Non-destructive checks "
                      "only; results are parsed from the JSON file.",
        install_hint="https://testssl.sh (git clone; add testssl.sh to PATH in the scanner image).",
    )

    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        target = request.target or request.asset.get("identifier", "")
        parts = urlsplit(target if "://" in target else f"https://{target}")
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme != "http" else 80)
        scheme = "https" if parts.scheme != "http" else "http"
        # Scope + SSRF check (resolves DNS and rejects private/metadata addresses outside an authorized private scope).
        try:
            resolved = ctx.guard.check_url(f"{scheme}://{host}:{port}/")
        except ScopeViolation as exc:
            return ToolResult(status="blocked", error=f"TLS scan target out of scope: {exc}")
        ip = resolved.pinned if resolved else host
        endpoint = f"{host}:{port}"
        ctx.budget.consume()
        ctx.rate.acquire()
        tmp = tempfile.mkdtemp(prefix="rt-testssl-")
        out_path = os.path.join(tmp, "testssl.json")
        try:
            argv = [self.binary, "--jsonfile", out_path, "--quiet", "--warnings", "batch", "--connect-timeout", "10",
                    "--openssl-timeout", "10", "--fast", "--ip", ip, f"{host}:{port}"]
            res = self.execute(argv, request, ctx, workdir=tmp)
            raw = b""
            if os.path.exists(out_path):
                with open(out_path, "rb") as fh:
                    raw = fh.read(16 * 1024 * 1024)
            if not raw and res.exit_code not in (0, 244):  # 244: testssl "some checks could not run"
                return ToolResult(status="failed",
                                  error=res.stderr.decode(errors="replace")[:500] or "testssl produced no output")
            findings = parse_testssl(raw, request.asset.get("id"), request.category, endpoint=endpoint)
            return ToolResult(findings=findings, raw_output=raw[:1_000_000],
                              stats={"findings": len(findings), "endpoint": endpoint},
                              checks_passed=[] if findings else [f"no weak TLS configuration reported for {endpoint}"])
        finally:
            ctx.rate.release()
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)
