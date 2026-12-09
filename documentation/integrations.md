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
