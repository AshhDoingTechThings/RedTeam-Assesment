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
