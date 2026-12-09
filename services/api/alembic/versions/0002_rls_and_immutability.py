"""PostgreSQL row-level security for tenant tables, immutable authorization records, append-only audit log.

Revision ID: 0002
Revises: 0001
"""
from __future__ import annotations

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TENANT_TABLES = [
    "projects", "assets", "domain_verifications", "scope_policies", "authorizations", "credential_references",
    "test_identities", "integrations", "assessments", "agent_runs", "agent_tasks", "scan_runs",
    "attack_surface_items", "findings", "evidence", "canary_resources", "approvals", "remediation_tasks", "reports",
    "notifications", "monitoring_schedules",
]

TENANT_PREDICATE = ("(current_setting('app.bypass_rls', true) = 'on' OR "
                    "org_id::text = current_setting('app.current_org', true))")


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")  # applies to the table owner too
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING {TENANT_PREDICATE} WITH CHECK {TENANT_PREDICATE}")
    # Audit log: tenant rows are isolated; the platform chain (org_id NULL) holds login events only.
    op.execute("ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON audit_logs USING ({TENANT_PREDICATE} OR org_id IS NULL) "
               f"WITH CHECK ({TENANT_PREDICATE} OR org_id IS NULL)")

    # Authorization records: content is immutable, revocation can be set exactly once, rows cannot be deleted.
    op.execute("""
    CREATE OR REPLACE FUNCTION rt_authorization_immutable() RETURNS trigger AS $$
    BEGIN
      IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'authorization records cannot be deleted';
      END IF;
      IF NEW.scope_snapshot IS DISTINCT FROM OLD.scope_snapshot OR NEW.statement IS DISTINCT FROM OLD.statement
         OR NEW.record_hash IS DISTINCT FROM OLD.record_hash OR NEW.signature IS DISTINCT FROM OLD.signature
         OR NEW.responsible_user_id IS DISTINCT FROM OLD.responsible_user_id
         OR NEW.valid_from IS DISTINCT FROM OLD.valid_from OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
         OR NEW.org_id IS DISTINCT FROM OLD.org_id OR NEW.project_id IS DISTINCT FROM OLD.project_id
         OR NEW.scope_policy_id IS DISTINCT FROM OLD.scope_policy_id THEN
        RAISE EXCEPTION 'authorization records are immutable';
      END IF;
      IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'revocation cannot be undone';
      END IF;
      RETURN NEW;
    END $$ LANGUAGE plpgsql;
    """)
    op.execute("CREATE TRIGGER authorization_immutable BEFORE UPDATE OR DELETE ON authorizations "
               "FOR EACH ROW EXECUTE FUNCTION rt_authorization_immutable()")
    op.execute("""
    CREATE OR REPLACE FUNCTION rt_audit_append_only() RETURNS trigger AS $$
    BEGIN
      RAISE EXCEPTION 'audit log is append-only';
    END $$ LANGUAGE plpgsql;
    """)
    op.execute("CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_logs "
               "FOR EACH ROW EXECUTE FUNCTION rt_audit_append_only()")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("DROP TRIGGER IF EXISTS audit_append_only ON audit_logs")
    op.execute("DROP FUNCTION IF EXISTS rt_audit_append_only()")
    op.execute("DROP TRIGGER IF EXISTS authorization_immutable ON authorizations")
    op.execute("DROP FUNCTION IF EXISTS rt_authorization_immutable()")
    for t in [*TENANT_TABLES, "audit_logs"]:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
