# API reference

- Base path: `/api/v1`.
- The live OpenAPI schema is at `/api/openapi.json`, and an interactive explorer is at `/api/docs`. Both are generated from the code and are authoritative; this page is a guide to them.

## Conventions

- **Authentication**: session cookie `rt_session` (`HttpOnly`, `Secure`, `SameSite=Strict`), set by `/auth/login` or `/auth/register`. Browser clients should call the API through the portal's same-origin `/api` proxy.
- **CSRF**: every `POST`/`PATCH`/`DELETE` except login and register must send the `rt_csrf` cookie value in the `X-CSRF-Token` header.
- **Tenancy**: resources live under `/orgs/{org_id}`. An object that belongs to another organization returns **404**, never 403, so its existence is not disclosed.
- **Authorization**: each route requires a permission (see the [admin guide](admin-guide.md#roles)). Without it the route returns 403.
- **Errors**: `{"detail": "..."}`.
  - 401: no or expired session
  - 403: permission denied or CSRF failure
  - 404: not found or other tenant
  - 409: conflict
  - 413: body larger than 2 MiB
  - 422: validation
  - 429: rate limited, with `Retry-After`
- **Rate limits** (per client IP, sliding window):
  - `RT_API_RATE_LIMIT_PER_MINUTE` across `/api/*`
  - login: 30 per 5 min per IP, and 10 per 5 min per email
  - registration: 10 per hour per IP
  - MFA: 10 per 5 min per user

## Auth and organizations

| Method | Path | Permission | Notes |
|---|---|---|---|
| POST | `/auth/register` | none | `{email, password, full_name, organization_name}`. Creates the user and an organization with that user as owner. Password: at least 12 characters, policy-checked. |
| POST | `/auth/login` | none | `{email, password}`. Returns the `/auth/me` shape. When MFA is enabled it has `mfa_pending: true` and the session is limited until `/auth/mfa/verify` succeeds. Locks out after `RT_LOGIN_MAX_FAILURES`. |
| POST | `/auth/mfa/verify` | pending session | `{code}`. Rotates the session. |
| POST | `/auth/logout` | session | Revokes the session server-side. |
| GET | `/auth/me` | session | User plus memberships and permissions. |
| POST | `/auth/mfa/setup` | session | Returns a TOTP secret and URI. |
| POST | `/auth/mfa/enable` | session | `{code}` |
| GET / POST | `/orgs/{org_id}/members` | `org:read` / `org:manage` | `{email, role}` |

## Projects, assets and scope

| Method | Path | Permission |
|---|---|---|
| GET / POST | `/orgs/{org_id}/projects` | `project:read` / `project:write` |
| GET | `/orgs/{org_id}/projects/{id}` | `project:read` |
| GET | `/orgs/{org_id}/assets` | `asset:read` |
| POST | `/orgs/{org_id}/projects/{id}/assets` | `asset:write`. Body `{asset_type, name, identifier, criticality, integration_id?, attributes}` |
| PATCH | `/orgs/{org_id}/assets/{id}` | `asset:write` |
| GET / POST | `/orgs/{org_id}/assets/{id}/verifications` | `asset:read` / `verification:write`. Body `{method: dns_txt\|http_file\|documented_authorization, document_reference?}`. Returns instructions. |
| POST | `/orgs/{org_id}/verifications/{id}/check` | `verification:write`. To accept a documented authorization the checker also needs `authorization:create`, and must be a different person from the requester (four-eyes) unless the checker is the org owner. |
| GET / POST | `/orgs/{org_id}/projects/{id}/scope-policies` | `project:read` / `scope:write` |
| GET | `/orgs/{org_id}/authorizations` | `project:read` |
| POST | `/orgs/{org_id}/projects/{id}/authorizations` | `authorization:create`. Body `{scope_policy_id, statement (≥ 40 chars), valid_days?, confirm: true}` |
| GET | `/orgs/{org_id}/authorizations/{id}/verify` | `project:read`. Checks the signature and record hash. |
| POST | `/orgs/{org_id}/authorizations/{id}/revoke` | `authorization:revoke`. One-way. |
| GET / POST | `/orgs/{org_id}/projects/{id}/identities` | `project:read` / `identity:write`. Secrets are write-only and never returned. |
| DELETE | `/orgs/{org_id}/identities/{id}` | `identity:write` |
| GET / POST | `/orgs/{org_id}/projects/{id}/canaries` | `project:read` / `canary:write`. Markers are unique per project (409 on duplicate). |
| GET / POST | `/orgs/{org_id}/integrations` | `org:read` / `integration:write` |
| POST | `/orgs/{org_id}/integrations/{id}/approve` | `org:manage` (owner) |

Scope policy body:

```json
{
  "name": "Staging web",
  "environment": "staging",
  "asset_ids": ["…"],
  "allowed_hosts": ["staging.example.com"],
  "allowed_ports": [443],
  "allowed_path_prefixes": ["/"],
  "excluded_paths": ["/admin/delete"],
  "allowed_categories": ["recon.discovery", "web.headers", "api.security"],
  "max_requests_per_second": 2,
  "max_concurrency": 2,
  "max_requests_total": 2000,
  "allow_private_network": false,
  "private_cidrs": [],
  "valid_days": 7
}
```

## Assessments

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET / POST | `/orgs/{org_id}/assessments` | `assessment:read` / `assessment:launch` | Body `{authorization_id, name, objective, categories, identity_ids}`. Categories must be within the authorization. |
| GET | `/orgs/{org_id}/assessments/{id}` | `assessment:read` | Status, tasks, coverage, summary, budget used |
| GET | `/orgs/{org_id}/assessments/{id}/activity` | `assessment:read` | Audit-derived live activity |
| POST | `/orgs/{org_id}/assessments/{id}/cancel` | `assessment:launch` | Emergency stop |
| POST | `/orgs/{org_id}/assessments/{id}/retest` | `assessment:launch` | Re-runs checks for open findings. A finding moves to `fixed` only when a retest no longer reproduces it. |
| GET | `/orgs/{org_id}/approvals` | `assessment:read` | |
| POST | `/orgs/{org_id}/approvals/{id}/decision` | `assessment:approve` | `{approve, comment}` |

Assessment statuses: `queued`, `running`, `awaiting_approval`, `paused`, `completed`, `failed`, `cancelled`.

## Findings, evidence, reports

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/orgs/{org_id}/findings` | `finding:read` | Filters: `project_id`, `assessment_id`, `category`, `category_prefix`, `severity`, `status`, `verification` |
| GET / PATCH | `/orgs/{org_id}/findings/{id}` | `finding:read` / `finding:write` | `{status: open\|in_remediation\|accepted_risk\|false_positive, comment}`. `fixed` cannot be set by hand. |
| GET | `/orgs/{org_id}/evidence` | `evidence:read` | |
| GET | `/orgs/{org_id}/evidence/{id}/content` | `evidence:read` | Decrypted, redacted content, served as an attachment with `X-Evidence-SHA256`. Every view is audited. |
| GET | `/orgs/{org_id}/evidence/{id}/verify` | `evidence:read` | Recomputes SHA-256 against the stored digest |
| GET | `/orgs/{org_id}/attack-surface` | `asset:read` | |
| GET | `/orgs/{org_id}/attack-graph` | `finding:read` | Nodes and edges built from open findings. Impact nodes appear only for validated or confirmed findings. |
| GET / PATCH | `/orgs/{org_id}/remediation[/{id}]` | `finding:read` / `remediation:write` | `{status, assignee_id, due_date}` |
| GET | `/orgs/{org_id}/reports` | `report:read` | |
| POST | `/orgs/{org_id}/assessments/{id}/reports` | `report:generate` | `{format: pdf\|html\|json}` |
| GET | `/orgs/{org_id}/reports/{id}/download` | `report:read` | Served as an attachment with `X-Report-SHA256`. HTML reports carry a `default-src 'none'` CSP. Downloads are audited. |

## Platform

| Method | Path | Permission |
|---|---|---|
| GET | `/catalog/categories`, `/catalog/tools` (with live health), `/catalog/agents` | any signed-in user |
| GET | `/orgs/{org_id}/dashboard` | `org:read` |
| GET | `/orgs/{org_id}/agent-runs` | `assessment:read` |
| GET | `/orgs/{org_id}/audit-logs`, `/orgs/{org_id}/audit-logs/verify` | `audit:read` |
| GET / POST | `/orgs/{org_id}/notifications`, `/orgs/{org_id}/notifications/read-all` | `org:read` |
| GET | `/orgs/{org_id}/monitoring` | `assessment:read` |
| POST | `/orgs/{org_id}/projects/{id}/monitoring` | `monitoring:write`. Body `{authorization_id, name, categories, identity_ids, interval_hours}` |
| POST | `/orgs/{org_id}/monitoring/{id}/toggle` | `monitoring:write` |

## Operational endpoints (outside `/api/v1`)

| Path | Notes |
|---|---|
| `/healthz` | Liveness |
| `/readyz` | Database connectivity. Returns 503 when the database is unavailable. |
| `/metrics` | Prometheus. Requires `Authorization: Bearer $RT_METRICS_TOKEN`. Returns 404 in staging and production when no token is configured. |

## Example: end-to-end with curl

```bash
API=http://localhost:3000/api/v1   # through the portal proxy
J=cookies.txt
curl -sc $J -H 'content-type: application/json' $API/auth/register \
  -d '{"email":"you@example.com","password":"a-long-unique-passphrase","full_name":"You","organization_name":"Acme"}'
CSRF=$(awk '$6=="rt_csrf"{print $7}' $J)
ORG=$(curl -sb $J $API/auth/me | jq -r '.memberships[0].org_id')
curl -sb $J -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' \
  $API/orgs/$ORG/projects -d '{"name":"Web estate"}'
```
