"""Dual operating mode: External Black Box and Authorized Full Red Team.

Existing assessments, findings and tasks become ``authorized_full`` (the only workflow that existed before).
Black Box assessments carry no authorization record; instead they hold a server-signed passive scope context.

Revision ID: 0005
Revises: 0004
"""
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

MODES = "('external_black_box', 'authorized_full')"


def upgrade() -> None:
    with op.batch_alter_table("assessments") as batch:
        batch.add_column(sa.Column("assessment_mode", sa.String(30), nullable=False,
                                   server_default="authorized_full"))
        batch.add_column(sa.Column("scope_context", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("target_host", sa.String(255), nullable=False, server_default=""))
        batch.alter_column("authorization_id", existing_type=sa.Uuid(), nullable=True)
        batch.create_check_constraint("ck_assessments_mode", f"assessment_mode IN {MODES}")
        # Full assessments always reference a signed authorization; Black Box ones never do and must carry
        # their signed passive scope context instead.
        batch.create_check_constraint(
            "ck_assessments_mode_context",
            "(assessment_mode = 'authorized_full' AND authorization_id IS NOT NULL AND scope_context IS NULL) OR "
            "(assessment_mode = 'external_black_box' AND authorization_id IS NULL AND scope_context IS NOT NULL)")
    op.create_index("ix_assessments_org_mode_created", "assessments", ["org_id", "assessment_mode", "created_at"])
    for table in ("findings", "agent_tasks", "reports"):
        with op.batch_alter_table(table) as batch:
            batch.add_column(sa.Column("assessment_mode", sa.String(30), nullable=False,
                                       server_default="authorized_full"))
            batch.create_check_constraint(f"ck_{table}_mode", f"assessment_mode IN {MODES}")
    if op.get_bind().dialect.name == "postgresql":
        # The mode and the scope an assessment is bound to can never change after creation - not through the
        # API, not through a compromised worker issuing a raw UPDATE.
        op.execute("""
        CREATE OR REPLACE FUNCTION rt_assessment_binding_immutable() RETURNS trigger AS $$
        BEGIN
            IF NEW.assessment_mode IS DISTINCT FROM OLD.assessment_mode
               OR NEW.authorization_id IS DISTINCT FROM OLD.authorization_id
               OR NEW.scope_context::text IS DISTINCT FROM OLD.scope_context::text
               OR NEW.target_host IS DISTINCT FROM OLD.target_host THEN
                RAISE EXCEPTION 'assessment mode and scope binding are immutable';
            END IF;
            RETURN NEW;
        END $$ LANGUAGE plpgsql;
        """)
        op.execute("CREATE TRIGGER assessment_binding_immutable BEFORE UPDATE ON assessments "
                   "FOR EACH ROW EXECUTE FUNCTION rt_assessment_binding_immutable()")
        op.execute("""
        CREATE OR REPLACE FUNCTION rt_mode_immutable() RETURNS trigger AS $$
        BEGIN
            IF NEW.assessment_mode IS DISTINCT FROM OLD.assessment_mode THEN
                RAISE EXCEPTION 'assessment_mode is immutable';
            END IF;
            RETURN NEW;
        END $$ LANGUAGE plpgsql;
        """)
        for table in ("findings", "agent_tasks"):
            op.execute(f"CREATE TRIGGER {table}_mode_immutable BEFORE UPDATE ON {table} "
                       "FOR EACH ROW EXECUTE FUNCTION rt_mode_immutable()")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table in ("findings", "agent_tasks"):
            op.execute(f"DROP TRIGGER IF EXISTS {table}_mode_immutable ON {table}")
        op.execute("DROP FUNCTION IF EXISTS rt_mode_immutable()")
        op.execute("DROP TRIGGER IF EXISTS assessment_binding_immutable ON assessments")
        op.execute("DROP FUNCTION IF EXISTS rt_assessment_binding_immutable()")
    for table in ("reports", "agent_tasks", "findings"):
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(f"ck_{table}_mode", type_="check")
            batch.drop_column("assessment_mode")
    op.drop_index("ix_assessments_org_mode_created", table_name="assessments")
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SELECT set_config('app.bypass_rls', 'on', true)")  # see every tenant's rows
    op.execute("DELETE FROM assessments WHERE assessment_mode = 'external_black_box'")
    with op.batch_alter_table("assessments") as batch:
        batch.drop_constraint("ck_assessments_mode_context", type_="check")
        batch.drop_constraint("ck_assessments_mode", type_="check")
        batch.alter_column("authorization_id", existing_type=sa.Uuid(), nullable=False)
        batch.drop_column("target_host")
        batch.drop_column("scope_context")
        batch.drop_column("assessment_mode")
