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
