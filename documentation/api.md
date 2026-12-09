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
