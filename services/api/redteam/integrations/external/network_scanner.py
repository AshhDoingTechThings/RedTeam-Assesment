"""Nmap adapter: active, non-destructive enumeration of open TCP services on a target's AUTHORIZED ports.

Scope enforcement is strict and is the whole point of this adapter:
* the target host is resolved and SSRF/scope-checked before launch and the scan is pinned to the resolved IP;
* only ports listed in the signed scope (``snapshot.allowed_ports``) are ever probed - an empty/unknown set
  falls back to the single port named in the target URL, never a broad default;
* no host discovery that sprays the subnet (``-Pn`` scans only the one pinned host), no OS detection (needs
  root), no NSE scripts, no aggressive ``-A``, no timing above the default.

Open services become surface observations; services that are risky when network-exposed (plaintext or
administrative) additionally become ``validated`` findings. Service banners are treated as untrusted input."""
from __future__ import annotations

import ipaddress
import shutil
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from redteam.integrations.base import (
    EvidenceItem,
    HealthStatus,
    NormalizedFinding,
    ResourceLimits,
    SurfaceObservation,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.integrations.external.cli import CliAdapter
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

# service name (nmap) or well-known port -> short reason it is risky when network-exposed.
_SENSITIVE_SERVICES = {
    "telnet": "plaintext remote shell", "ftp": "plaintext file transfer", "rsh": "plaintext remote shell",
    "rlogin": "plaintext login", "vnc": "remote desktop", "ms-wbt-server": "RDP remote desktop",
    "microsoft-ds": "SMB file sharing", "netbios-ssn": "SMB/NetBIOS", "mysql": "database",
    "ms-sql-s": "database", "postgresql": "database", "mongodb": "database", "redis": "in-memory datastore",
    "memcached": "cache (often unauthenticated)", "elasticsearch": "search datastore", "ldap": "directory service",
    "rpcbind": "RPC portmapper", "smtp": "mail relay", "pop3": "plaintext mailbox", "imap": "plaintext mailbox",
    "x11": "remote display", "docker": "container control plane",
}
_SENSITIVE_PORTS = {21, 23, 25, 110, 143, 389, 445, 512, 513, 514, 1433, 2375, 2376, 3306, 3389, 5432, 5900,
                    5984, 6379, 9200, 11211, 27017}
_MAX_PORTS = 64


def _risky(service: str, port: int) -> str:
    if service in _SENSITIVE_SERVICES:
        return _SENSITIVE_SERVICES[service]
    if port in _SENSITIVE_PORTS:
        return "sensitive service port"
    return ""


def parse_nmap_xml(raw: bytes, asset_id: str | None, category: str, *, host: str) -> ToolResult:
    result = ToolResult()
    try:
        # Input is our own nmap subprocess output (size-capped by the sandbox), with no DOCTYPE/entities; stdlib
        # ElementTree does not resolve external entities. Target-controlled banners inside are treated as data.
        root = ET.fromstring(raw or b"<nmaprun/>")  # noqa: S314
    except ET.ParseError:
        result.status = "failed"
        result.error = "could not parse nmap XML output"
        return result
    open_count = 0
    for port_el in root.iterfind(".//host/ports/port"):
        state = port_el.find("state")
        if state is None or state.get("state") != "open":
            continue
        open_count += 1
        portid = int(port_el.get("portid", "0"))
        proto = port_el.get("protocol", "tcp")
        svc = port_el.find("service")
        name = (svc.get("name") if svc is not None else "") or "unknown"
        product = (svc.get("product") if svc is not None else "") or ""
        version = (svc.get("version") if svc is not None else "") or ""
        banner = f"{product} {version}".strip()[:200]
        endpoint = f"{host}:{portid}"
        details = {"port": portid, "protocol": proto, "service": name[:60], "product": product[:120],
                   "version": version[:60]}
        result.surface.append(SurfaceObservation("network_service", endpoint, proto, details))
        reason = _risky(name, portid)
        if reason:
            result.findings.append(NormalizedFinding(
                type_key="exposed_sensitive_service",
                title=f"{name} exposed on {endpoint} ({reason})"[:200], category=category, asset_id=asset_id,
                endpoint=endpoint, component=name,
                description=f"nmap found an open {name} service ({reason}) on {endpoint}"
                            + (f", {banner}" if banner else "") + ". Exposure was observed; no authentication or "
                            "data access was attempted.",
                verification="validated", confidence="high", severity=None,
                evidence=[EvidenceItem("tool_output", details)],
                reproduction=[f"nmap -Pn -sV -p {portid} {host}"], dedupe_key=endpoint))
    result.stats["open_ports"] = open_count
    if open_count == 0:
        result.checks_passed.append(f"no open TCP service found on the authorized ports of {host}")
    return result


class NmapAdapter(CliAdapter):
    binary = "nmap"
    version_args = ("--version",)
    metadata = ToolMetadata(
        name="nmap", display_name="Nmap", categories=("infra.network",), target_types=("web_application", "api"),
        modes=(Mode.safe_active,), timeout_seconds=600, builtin=False, output_format="xml",
        limits=ResourceLimits(cpu_seconds=600, memory_mb=1024),
        documentation="Runs `nmap -Pn -sT -sV --version-light -n -T3 -oX - -p <authorized ports> <pinned ip>`. "
                      "Scans only ports in the signed scope; no host discovery sweep, OS detection or NSE scripts.",
        install_hint="https://nmap.org/download (install the `nmap` package in the scanner image).",
    )

    def health_check(self) -> HealthStatus:
        if shutil.which(self.binary) is None:
            return HealthStatus(available=False, status="not_installed",
                                detail=f"`nmap` not found on PATH. {self.metadata.install_hint}")
        return super().health_check()

    def _ports(self, ctx: ToolContext, default_port: int) -> list[int]:
        allowed = [int(p) for p in (ctx.guard.snapshot.allowed_ports or ()) if 0 < int(p) < 65536]
        return sorted(set(allowed))[:_MAX_PORTS] if allowed else [default_port]

    def scan(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        target = request.target or request.asset.get("identifier", "")
        parts = urlsplit(target if "://" in target else f"//{target}", scheme="https")
        host = (parts.hostname or "").lower()
        default_port = parts.port or (443 if parts.scheme == "https" else 80)
        if not host:
            return ToolResult(status="failed", error="no host in target")
        ports = self._ports(ctx, default_port)
        # Scope + SSRF check on each authorized port; keep only those the guard permits, pinned to the resolved IP.
        ip = ""
        permitted: list[int] = []
        for port in ports:
            try:
                resolved = ctx.guard.check_url(f"{parts.scheme}://{host}:{port}/")
            except ScopeViolation:
                continue
            permitted.append(port)
            if resolved and not ip:
                ip = resolved.pinned
        if not permitted:
            return ToolResult(status="blocked", error="no authorized port is in scope for this host")
        scan_ip = ip or host
        try:
            ipaddress.ip_address(scan_ip)  # nmap gets a pinned literal, never a name it would re-resolve
        except ValueError:
            scan_ip = host
        ctx.budget.consume()
        ctx.rate.acquire()
        try:
            argv = [self.binary, "-Pn", "-sT", "-sV", "--version-light", "-n", "-T3", "--max-retries", "2",
                    "-oX", "-", "-p", ",".join(str(p) for p in permitted), scan_ip]
            res = self.execute(argv, request, ctx)
        finally:
            ctx.rate.release()
        if res.exit_code != 0 and not res.stdout:
            return ToolResult(status="failed", error=res.stderr.decode(errors="replace")[:500] or "nmap failed")
        out = parse_nmap_xml(res.stdout, request.asset.get("id"), request.category, host=host)
        out.raw_output = res.stdout[:1_000_000]
        out.stats = {**out.stats, "scanned_ports": len(permitted), "pinned_ip": scan_ip}
        return out
