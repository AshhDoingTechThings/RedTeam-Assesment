# Integrations and tool adapters

Every testing action runs through a typed adapter (`services/api/redteam/integrations`), after the policy engine has approved the task. Adapters never take free-form commands.

To see live status, open **Integrations** in the portal, call `GET /api/v1/catalog/tools`, or run:

```bash
cd services/api && .venv/bin/python -m redteam.cli tools
```

Health statuses:
- `ready`: installed and responding (the version is reported)
- `not_installed`: binary, package or endpoint missing; the detail includes install instructions
- `misconfigured`: present but configuration is invalid
- `error`: health check failed

A task whose tool is not `ready` is **not run**. It shows as *not tested* in coverage and reports, with the reason.

## Status in this build

| Adapter | Categories | Mode | Status in the development environment | Verified how |
|---|---|---|---|---|
| `rt-discovery` | recon.discovery | passive | ready (built-in) | Live against the lab app, integration tests |
| `rt-web-config` | web.headers, web.cors, auth.session | passive / safe_active | ready (built-in) | Live against the lab app |
| `rt-exposure` | web.exposure | safe_active | ready (built-in) | Live against the lab app |
| `rt-api-security` | api.security | safe_active | ready (built-in) | Live against the lab app |
| `rt-access-control` | authz.access_control, data.exposure | safe_active | ready (built-in) | Live against the lab app with canaries (confirmed BFLA and synthetic record access) |
| `rt-session-invalidation` | auth.session_invalidation | intrusive (approval) | ready (built-in) | Live against the lab app |
| `rt-db-audit` | db.config_audit | passive | ready (psycopg bundled) | Live against local PostgreSQL (`test_database_audit_reads_catalog_only`) |
| `rt-cloud-aws` | cloud.config_audit | passive | not installed (`boto3` extra) | Not run; no AWS account in this environment |
| `semgrep` | code.sast | passive | not installed locally; pinned in scanner image | Parser unit test only |
| `trivy` | code.dependencies | passive | not installed locally; pinned in scanner image | Parser unit test only |
| `gitleaks` | code.secrets | passive | not installed locally; pinned in scanner image | Parser unit test only (secret values dropped) |
| `nuclei` | web.dast_active | intrusive (approval) | not installed locally; pinned in scanner image | Parser unit test only |
| `zap` | web.dast_passive, web.dast_active | safe_active / intrusive | daemon not configured | Parser unit test only |
| `playwright` | evidence.screenshot | passive | ready (browser extra installed) | Health check |

## Built-in engines

All of them use `ScopedHttpClient`. Every request:
- is scope-checked (host, port, path, exclusions)
- is SSRF-checked with DNS pinning
- counts against the request budget
- is paced by the AIMD rate controller
- is cancellable

| Engine | What it does | Needs |
|---|---|---|
| `rt-discovery` | Bounded same-scope crawl (40 pages, depth 3), robots.txt, sitemap.xml, security.txt, OpenAPI/Swagger discovery. Out-of-scope links are recorded, never fetched. | A verified web or API asset |
| `rt-web-config` | Security headers, cookie flags, version disclosure, CORS (one probe with a non-routable Origin). Findings are deduplicated per origin. | — |
| `rt-exposure` | GET on 8 well-known sensitive paths (`/.env`, `/.git/HEAD`, …) with content-signature validation, so a soft-404 is not a finding. Excerpts are masked. | — |
| `rt-api-security` | Calls documented GET operations without path parameters, anonymously and as each approved identity. Checks that declared auth is enforced and flags sensitive-looking fields. Never calls mutating methods. | An OpenAPI spec discovered by recon |
| `rt-access-control` | Reads canary resources as every approved identity and compares the result with `expected_access`. A canary marker returned to a denied identity is a **confirmed** authorization failure or verified synthetic data access. | Canary resources plus at least two test identities |
| `rt-session-invalidation` | Uses the identity's session, logs out, then reuses the session. A 2xx after logout is confirmed. Consumes the session, so it is intrusive and needs approval. | One identity with `logout_url` / `protected_url` attributes on the asset |
| `rt-db-audit` | Read-only session with a 5s statement timeout. Catalog metadata only: superuser login roles, PUBLIC privileges, RLS on tables, TLS, password hashing, connection logging. Never reads table rows. | A `postgres_audit` integration (DSN in the vault) linked to a `database` asset |
| `rt-cloud-aws` | Read-only: S3 public ACL/policy and Block Public Access, security groups open to the internet on admin ports, IAM console users without MFA, root access keys. API errors are recorded as notes, so a check that did not run is visible. | `uv sync --extra cloud`, plus an `aws` integration holding credentials for a role with the AWS-managed `SecurityAudit` policy |

## External tools

External tools open their own connections, so `ScopedHttpClient` does not cover them. Compensating controls:
- The target is scope-checked, including DNS resolution, before launch.
- Only in-scope URLs plus host and path restrictions are passed to the tool.
- Out-of-band interaction (interactsh) and update checks are disabled.
- The executor runs each tool with:
  - argv only, for allowlisted binaries
  - a fresh sandbox directory
  - a scrubbed environment
  - rlimits on CPU, address space, open files and file size
  - a timeout and a cap on output size
  - its own process group, killed on cancel or timeout
- In production the scanner runs on an egress-filtered network that denies private, link-local and metadata ranges (compose `egress` network, k8s `NetworkPolicy`).
- Active or attack modes (`web.dast_active`) are intrusive and always need human approval.
- Tool findings arrive as **suspected** unless the tool supplies reproducible evidence. The platform never promotes them to confirmed on the tool's word alone.

### Semgrep (code.sast)
- **Install**:
  - In the scanner image: semgrep 1.128.1 in an isolated venv.
  - Locally: `pipx install semgrep==1.128.1`.
- **Configuration**:
  - A `repository` asset whose identifier is a directory under `RT_REPOSITORY_ROOT`, or an HTTPS git URL, which is shallow-cloned into the sandbox.
  - Compose mounts `RT_REPOSITORIES_DIR` read-only at `/repos`.
  - Default rulesets: `p/owasp-top-ten`, `p/secrets`.
  - Runs with `--metrics=off`. Matched source lines are not copied into evidence.
- **Health**: `semgrep --version`.

### Trivy (code.dependencies)
- **Install**:
  - Scanner image: trivy 0.64.1, verified against the vendor checksum file.
  - Locally: `brew install trivy`.
- **Configuration**:
  - Same repository requirements as Semgrep.
  - Runs `trivy fs --scanners vuln,misconfig`.
  - Pass `params.offline=true` to use only the pre-fetched DB.
- **Health**: `trivy --version`.

### Gitleaks (code.secrets)
- **Install**:
  - Scanner image: gitleaks 8.27.2, checksum-verified.
  - Locally: `brew install gitleaks`.
- **Configuration**:
  - Same repository requirements.
  - Runs with `--redact`, and the normalizer also drops secret values.
- **Health**: `gitleaks version`.

### Nuclei (web.dast_active, intrusive)
- **Install**:
  - Scanner image: nuclei 3.4.7, checksum-verified.
  - Templates are baked in under `RT_NUCLEI_HOME=/opt/nuclei`.
- **Configuration**:
  - Rate-limited to the scope policy.
  - Template tags `dos`, `fuzz` and `brute-force` are excluded.
  - Runs with `-no-interactsh -disable-update-check`.
- **Health**: `nuclei -version`.

### OWASP ZAP (web.dast_passive / web.dast_active)
- **Install**: `docker compose --profile zap up -d zap` (image `zaproxy/zap-stable:2.16.1`).
- **Configuration**:
  - `ZAP_API_KEY` is required for the daemon.
  - The scanner needs `RT_ZAP_API_URL=http://zap:8090` and `RT_ZAP_API_KEY`.
  - The adapter creates a context restricted to the authorized hosts and paths, spiders, and waits for passive scanning.
  - The active scan runs only for `web.dast_active`.
- **Health**: calls the ZAP API `core/view/version`. Reports `not_installed` when `RT_ZAP_API_URL` is unset.

### Playwright (evidence.screenshot)
- **Install**:
  - Locally: `uv sync --extra browser && .venv/bin/playwright install chromium`.
  - Scanner image: build with `SCANNER_WITH_BROWSER=true` (sets the `WITH_BROWSER` build argument).
- **Configuration**:
  - Every browser request is intercepted.
  - Anything the scope guard does not allow (third-party, internal) is aborted.
- **Health**: imports Playwright and reports its version.

## Platform integrations

Create these under **Integrations** (`POST /orgs/{id}/integrations`).

| Kind | Purpose | Secret | Approval |
|---|---|---|---|
| `private_network` | Lets scope policies include listed private CIDRs (internal staging) | — | Org owner only. Requests from anyone else stay `pending_approval`. |
| `postgres_audit` | DSN for `rt-db-audit`. Use a dedicated read-only role. | DSN (vault) | — |
| `aws` | Credentials for `rt-cloud-aws` (SecurityAudit role) | JSON key pair (vault) | — |
| `test_account_provisioner` | Records how test identities are provisioned (`provision_url`) | optional API key | — |

Secrets are encrypted in the vault and never returned by the API. They are released only to the adapter that needs them, inside an envelope sealed with `RT_SCANNER_KEY`.

## Writing a new adapter

1. Subclass `ToolAdapter` (or `CliAdapter` for a binary) in `integrations/native` or `integrations/external`.
2. Declare `ToolMetadata`:
   - name, display name
   - categories (must exist in `policy/catalog.py`)
   - target types, modes, timeout, `ResourceLimits`
   - documentation, install hint
3. Implement `health_check()` so it never raises, and `run(request, ctx) -> ToolResult`.
   - Use `ctx.http()` for HTTP (scope, SSRF, budget, rate and cancel come with it).
   - For a CLI, use `self.execute(argv, ...)`.
   - Check `ctx.cancel_check()` inside loops.
4. Return `NormalizedFinding`s. Claim `validated` or `confirmed` only with an `EvidenceItem`; the evidence gate downgrades anything else. Set `dedupe_scope="origin"` for site-wide configuration issues. Report `checks_passed` and `checks_not_run` honestly; they drive coverage.
5. Register the adapter in `integrations/registry.py`, add a parser test with representative output, and add the binary to the scanner image with a pinned version and checksum verification.
