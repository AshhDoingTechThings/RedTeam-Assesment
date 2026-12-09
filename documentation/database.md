# Database design

PostgreSQL 17, managed with SQLAlchemy 2 models (`services/api/redteam/db/models.py`) and Alembic migrations (`services/api/alembic/versions`). Primary keys are UUIDs. Timestamps are `timestamptz`. JSON columns are `JSONB`.

## Migrations

| Revision | Purpose |
|---|---|
| `0001` | Initial schema: all tables, indexes and foreign keys |
| `0002` | Row-level security on tenant tables; immutable `authorizations`; append-only `audit_logs` |
| `0003` | `findings.affected_endpoints` (origin-level deduplication of site-wide weaknesses) |
| `0004` | Canary markers unique per project (`project_id, marker`) instead of platform-wide, which leaked cross-tenant existence |

To apply them, run `python -m redteam.cli migrate` (alembic upgrade head, then RBAC seed), or in compose `docker compose --profile tools run --rm migrate`.

## Entities

**Identity and tenancy**
- `organizations`: tenant root.
- `users`: email, password hash (argon2id), MFA secret (encrypted), failed-login counter, lockout timestamp.
- `roles`, `permissions`, `role_permissions`: seeded from `security/rbac.py` (owner, admin, analyst, viewer).
- `memberships`: user ↔ organization ↔ role.
- `user_sessions`: token and CSRF hashes only, plus IP, user agent, MFA state, idle and absolute expiry, revocation.

**Targets and authorization**
- `projects`: grouping inside an organization.
- `assets`: type (`web_application`, `api`, `database`, `cloud_account`, `repository`), environment, criticality, verification status.
- `domain_verifications`: method (`dns_txt`, `http_file`, `documented_authorization`), token, attempts, result.
- `scope_policies`: hosts, ports, path prefixes, exclusions, categories, maximum mode, request budget, rate, private CIDRs.
- `authorizations`: signed statement, scope snapshot, record hash, validity window, responsible user, revocation.
- `credential_references`: encrypted secret blobs (vault).
- `test_identities`: customer-supplied test accounts, with a role label and a pointer to a credential reference.
- `integrations`: `private_network`, `postgres_audit`, `aws`, `test_account_provisioner`; config, status (`configured`, `pending_approval`, `approved`), credential reference.
- `canary_resources`: synthetic records with a marker, the owning identity, and which identities must not see them.

**Execution**
- `assessments`: profile, categories, status, budget, cancellation, linked authorization.
- `agent_runs`: planner (deterministic or LLM provider), plan rationale, phase.
- `agent_tasks`: agent, tool, category, mode, status, approval requirement, rationale, result summary (counts, checks passed and not run, error).
- `scan_runs`: one adapter execution: tool version, requests, timings, raw output reference and digest.
- `approvals`: intrusive task approvals, with decision, approver and comment.

**Results**
- `attack_surface_items`: routes, forms, API operations, technologies, specs.
- `findings`:
  - fingerprint (unique per project)
  - severity, CVSS vector and score, risk score, confidence
  - verification level, exposure class
  - endpoint, `affected_endpoints`
  - CWE and OWASP references
  - status, occurrences, first/last seen, history
- `evidence`: object key, SHA-256, size, content type, redaction flag, linked finding and scan run.
- `remediation_tasks`: per finding, with status and owner.
- `reports`: format, object key, SHA-256, generator.

**Operations**
- `notifications`: per user, per organization.
- `monitoring_schedules`: recurring assessments; the scheduler dispatches due ones every 5 minutes.
- `audit_logs`: `seq`, previous hash, hash, actor, action, resource, IP and redacted details. Platform-level events (org NULL) hold login events only.

## Tenant isolation

Defence in depth:

1. **Application**: every query filters on `org_id`, and `get_or_404` returns 404 for objects belonging to another tenant.
2. **Database**: `ENABLE` and `FORCE ROW LEVEL SECURITY` on every tenant table. The policy is:

   ```sql
   USING (current_setting('app.bypass_rls', true) = 'on'
          OR org_id::text = current_setting('app.current_org', true))
   ```

   The session factory sets `app.current_org` with `set_config(..., true)` in an `after_begin` listener, so it applies again on every transaction. `app.bypass_rls` is set only by `system_session()`, which is used by the CLI and startup seed, the orchestrator graph (it scopes its own queries to the assessment's organization), the monitoring scheduler and stall recovery. Request handlers never bypass RLS. `users`, `roles` and `permissions` are platform tables without RLS, which is how login finds the account before a tenant is known.
3. **Role**: the application connects as a non-superuser role (superusers bypass RLS). `test_auth_and_tenancy.py` checks RLS at the SQL level, as well as through the API.

## Integrity controls in the database

- `authorizations`: a trigger rejects DELETE and any change to the statement, scope snapshot, hash, signature, window, responsible user or linkage. `revoked_at` can be set once.
- `audit_logs`: a trigger rejects UPDATE and DELETE. Each organization has its own chain: every entry stores `seq`, `prev_hash` and `hash = SHA-256(canonical JSON of prev_hash, org, seq, actor, action, resource, IP, details, timestamp)`. `GET /orgs/{id}/audit-logs/verify` walks the chain.
- `findings`: unique `(project_id, fingerprint)` makes deduplication atomic (the fingerprint includes the asset).
- `canary_resources`: unique `(project_id, marker)`.

## Retention and backup

There is no automatic purge yet. Recommended policy: keep evidence objects and the audit log for the contract retention period. Back up PostgreSQL (PITR/WAL archiving) and the evidence bucket (versioned, object-locked) together, because evidence digests in the database must match the stored objects. See [deployment.md](deployment.md#backup-and-recovery).
