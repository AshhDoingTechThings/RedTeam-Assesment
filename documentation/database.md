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
