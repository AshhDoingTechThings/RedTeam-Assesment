"""Assessment categories: the unit of authorization. Customers opt into categories; tools declare which
categories they serve; the policy engine refuses any task whose category is not authorized."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Mode(str, Enum):
    passive = "passive"  # observes normal responses only
    safe_active = "safe_active"  # sends benign, non-mutating requests designed for testing
    intrusive = "intrusive"  # may change state, generate load or touch sessions: always needs human approval


@dataclass(frozen=True)
class Category:
    key: str
    label: str
    mode: Mode
    target_types: tuple[str, ...]
    description: str
    references: tuple[str, ...] = ()
    requires_identity: bool = False


CATEGORIES: dict[str, Category] = {
    c.key: c
    for c in [
        Category("recon.discovery", "Asset & route discovery", Mode.passive, ("web_application", "api"),
                 "Crawl in-scope pages, robots.txt, sitemap, security.txt and published API specifications.",
                 ("WSTG-INFO-01", "WSTG-INFO-06", "WSTG-INFO-07")),
        Category("web.headers", "Security headers & cookies", Mode.passive, ("web_application", "api"),
                 "Review HTTP security headers, cookie attributes and information disclosure headers.",
                 ("WSTG-CONF-07", "WSTG-SESS-02", "ASVS-V14.4")),
        Category("web.cors", "CORS policy", Mode.safe_active, ("web_application", "api"),
                 "Check whether arbitrary origins are trusted for credentialed cross-origin requests.",
                 ("WSTG-CLNT-07", "ASVS-V14.5")),
        Category("web.exposure", "Sensitive file exposure", Mode.safe_active, ("web_application", "api"),
                 "Request a short list of well-known sensitive paths (.git, .env, backups) and validate content.",
                 ("WSTG-CONF-04", "WSTG-CONF-05")),
        Category("api.security", "API authentication & data exposure", Mode.safe_active, ("api", "web_application"),
                 "Inventory documented API operations, check that protected operations reject anonymous calls "
                 "and look for excessive data exposure.",
                 ("API2:2023", "API3:2023", "API9:2023")),
        Category("auth.session", "Session management", Mode.passive, ("web_application", "api"),
                 "Inspect session tokens and cookies issued to approved test identities.",
                 ("WSTG-SESS-01", "WSTG-SESS-02", "ASVS-V3"), requires_identity=True),
        Category("auth.session_invalidation", "Logout invalidation", Mode.intrusive, ("web_application", "api"),
                 "Log out an approved test identity and confirm its session token stops working. Consumes the "
                 "test session.", ("WSTG-SESS-06", "ASVS-V3.3"), requires_identity=True),
        Category("authz.access_control", "Access control (BOLA/BFLA)", Mode.safe_active, ("web_application", "api"),
                 "Request owner-registered canary resources with each approved identity and compare with the "
                 "expected permission matrix.", ("WSTG-ATHZ-02", "WSTG-ATHZ-04", "API1:2023", "API5:2023"),
                 requires_identity=True),
        Category("data.exposure", "Synthetic data exposure verification", Mode.safe_active, ("web_application", "api"),
                 "Create owner-approved synthetic canary records, verify they are not readable beyond their "
                 "permission boundary, then clean them up.", ("WSTG-ATHZ-04", "API3:2023"), requires_identity=True),
        Category("db.config_audit", "Database configuration audit", Mode.passive, ("database",),
                 "Read-only inspection of roles, privileges, row-level security, TLS and auth settings through "
                 "an owner-authorized connection. Never reads table data.", ("ASVS-V14.1", "CIS-PostgreSQL")),
        Category("cloud.config_audit", "Cloud configuration audit", Mode.passive, ("cloud_account",),
                 "Review storage exposure, IAM hygiene and network rules through an authorized read-only role.",
                 ("CIS-AWS",)),
        Category("code.sast", "Static analysis", Mode.passive, ("repository",),
                 "Semgrep static analysis of an authorized repository.", ("ASVS-V5",)),
        Category("code.secrets", "Secret scanning", Mode.passive, ("repository",),
                 "Gitleaks scan for committed credentials (findings are redacted).", ("ASVS-V2.10",)),
        Category("code.dependencies", "Dependency & IaC scanning", Mode.passive, ("repository",),
                 "Trivy filesystem scan for vulnerable dependencies and misconfigurations.", ("A06:2021",)),
        Category("web.dast_passive", "DAST passive scan", Mode.safe_active, ("web_application", "api"),
                 "OWASP ZAP spider and passive scan rules.", ("WSTG",)),
        Category("web.dast_active", "DAST active scan", Mode.intrusive, ("web_application", "api"),
                 "OWASP ZAP active scan / Nuclei templates that send attack payloads. Requires approval.",
                 ("WSTG-INPV",)),
        Category("evidence.screenshot", "Browser evidence capture", Mode.passive, ("web_application",),
                 "Playwright screenshots of in-scope pages for evidence.", ()),
        # Public intelligence: ordinary public requests or public data sources only (usable in both modes).
        Category("public.dns", "Public DNS intelligence", Mode.passive, ("web_application", "api"),
                 "Resolve public DNS records (A/AAAA/CNAME/MX/NS/TXT/CAA) and email-authentication policy.",
                 ("WSTG-INFO-02",)),
        Category("public.tls", "TLS configuration", Mode.passive, ("web_application", "api"),
                 "One standard TLS handshake: negotiated protocol, certificate validity, hostname and expiry.",
                 ("WSTG-CRYP-01",)),
        Category("public.ct", "Certificate transparency intelligence", Mode.passive, ("web_application", "api"),
                 "Public certificate-transparency logs for related hostnames. The target is not contacted; "
                 "discovered hostnames are recorded, never scanned.", ("WSTG-INFO-04",)),
        Category("public.js_assets", "Public JavaScript analysis", Mode.passive, ("web_application",),
                 "Fetch JavaScript linked from public pages: library versions, referenced endpoints, source-map "
                 "references and credential-pattern indicators (values are never stored).", ("WSTG-INFO-05",)),
        Category("public.exposure_indicators", "Public exposure indicators", Mode.passive,
                 ("web_application", "api"),
                 "Record sensitive-looking resources referenced by public pages, robots.txt or sitemaps "
                 "without requesting them.", ("WSTG-CONF-04",)),
        Category("intel.advisories", "Public advisory correlation", Mode.passive, ("web_application", "api"),
                 "Correlate fingerprinted component versions with public vulnerability advisories (OSV).",
                 ("OWASP A06:2021",)),
        Category("infra.network", "Network service & port exposure", Mode.safe_active, ("web_application", "api"),
                 "Enumerate open TCP services and versions on authorized ports of the target host (active, "
                 "non-destructive). Only ports in the authorized scope are probed.",
                 ("WSTG-INFO-06", "WSTG-CONF-01")),
    ]
}


def category(key: str) -> Category:
    if key not in CATEGORIES:
        raise KeyError(f"unknown assessment category {key!r}")
    return CATEGORIES[key]
