"""Two independent assessment axes: knowledge mode and authorization scope.

``assessment_mode`` (0005) stays as the backward-compatible name of the authorization scope:
external_black_box <-> external_discovery, authorized_full <-> authorized_adversarial. Existing records are
backfilled: External Black Box assessments are Black Box knowledge; authorized assessments are inferred from what
they used (code/database/cloud categories -> white_box, test identities or identity categories -> grey_box,
otherwise black_box).

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

KNOWLEDGE = "('black_box', 'grey_box', 'white_box')"
SCOPES = "('external_discovery', 'authorized_adversarial')"
WHITE = ("code.sast", "code.secrets", "code.dependencies", "db.config_audit", "cloud.config_audit")
GREY = ("authz.access_control", "data.exposure", "auth.session_invalidation")


def upgrade() -> None:
    pg = op.get_bind().dialect.name == "postgresql"
    if pg:
        # Backfills must see every tenant's rows: row-level security would otherwise hide them all.
        op.execute("SELECT set_config('app.bypass_rls', 'on', true)")
        op.execute("ALTER TABLE assessments DISABLE TRIGGER assessment_binding_immutable")
    with op.batch_alter_table("assessments") as batch:
        batch.add_column(sa.Column("knowledge_mode", sa.String(20), nullable=False, server_default="black_box"))
        batch.add_column(sa.Column("authorization_scope", sa.String(30), nullable=False,
                                   server_default="authorized_adversarial"))
    op.execute("UPDATE assessments SET authorization_scope = CASE assessment_mode WHEN 'external_black_box' "
               "THEN 'external_discovery' ELSE 'authorized_adversarial' END")
    if pg:
        # Built from the module constants above only (no external input).
        white = " OR ".join(f"categories::jsonb ? '{c}'" for c in WHITE)
        grey = " OR ".join(f"categories::jsonb ? '{c}'" for c in GREY)
        op.execute(f"UPDATE assessments SET knowledge_mode = CASE WHEN assessment_mode = 'external_black_box' "  # noqa: S608
                   f"THEN 'black_box' WHEN {white} THEN 'white_box' WHEN {grey} OR "
                   f"jsonb_array_length(identity_ids::jsonb) > 0 THEN 'grey_box' ELSE 'black_box' END")
    with op.batch_alter_table("assessments") as batch:
        batch.create_check_constraint("knowledge", f"knowledge_mode IN {KNOWLEDGE}")
        batch.create_check_constraint("scope", f"authorization_scope IN {SCOPES}")
        batch.create_check_constraint(
            "scope_matches_mode",
            "(authorization_scope = 'external_discovery' AND assessment_mode = 'external_black_box' "
            " AND knowledge_mode = 'black_box') OR "
            "(authorization_scope = 'authorized_adversarial' AND assessment_mode = 'authorized_full')")
    for table in ("findings", "agent_tasks", "reports"):
        with op.batch_alter_table(table) as batch:
            batch.add_column(sa.Column("knowledge_mode", sa.String(20), nullable=False, server_default="black_box"))
            batch.create_check_constraint("knowledge", f"knowledge_mode IN {KNOWLEDGE}")
    if pg:
        op.execute("UPDATE findings f SET knowledge_mode = a.knowledge_mode FROM assessments a "
                   "WHERE f.assessment_id = a.id")
        op.execute("UPDATE agent_tasks t SET knowledge_mode = a.knowledge_mode FROM assessments a "
                   "WHERE t.assessment_id = a.id")
        op.execute("UPDATE reports r SET knowledge_mode = a.knowledge_mode FROM assessments a "
                   "WHERE r.assessment_id = a.id")
        op.execute("""
        CREATE OR REPLACE FUNCTION rt_assessment_binding_immutable() RETURNS trigger AS $$
        BEGIN
            IF NEW.assessment_mode IS DISTINCT FROM OLD.assessment_mode
               OR NEW.authorization_scope IS DISTINCT FROM OLD.authorization_scope
               OR NEW.knowledge_mode IS DISTINCT FROM OLD.knowledge_mode
               OR NEW.authorization_id IS DISTINCT FROM OLD.authorization_id
               OR NEW.scope_context::text IS DISTINCT FROM OLD.scope_context::text
               OR NEW.target_host IS DISTINCT FROM OLD.target_host THEN
                RAISE EXCEPTION 'assessment mode and scope binding are immutable';
            END IF;
            RETURN NEW;
        END $$ LANGUAGE plpgsql;
        """)
        op.execute("ALTER TABLE assessments ENABLE TRIGGER assessment_binding_immutable")
        op.execute("""
        CREATE OR REPLACE FUNCTION rt_mode_immutable() RETURNS trigger AS $$
        BEGIN
            IF NEW.assessment_mode IS DISTINCT FROM OLD.assessment_mode
               OR NEW.knowledge_mode IS DISTINCT FROM OLD.knowledge_mode THEN
                RAISE EXCEPTION 'assessment_mode and knowledge_mode are immutable';
            END IF;
            RETURN NEW;
        END $$ LANGUAGE plpgsql;
        """)


def downgrade() -> None:
    pg = op.get_bind().dialect.name == "postgresql"
    for table in ("reports", "agent_tasks", "findings"):
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint("knowledge", type_="check")
            batch.drop_column("knowledge_mode")
    if pg:
        op.execute("ALTER TABLE assessments DISABLE TRIGGER assessment_binding_immutable")
    with op.batch_alter_table("assessments") as batch:
        batch.drop_constraint("scope_matches_mode", type_="check")
        batch.drop_constraint("scope", type_="check")
        batch.drop_constraint("knowledge", type_="check")
        batch.drop_column("authorization_scope")
        batch.drop_column("knowledge_mode")
    if pg:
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
        op.execute("""
        CREATE OR REPLACE FUNCTION rt_mode_immutable() RETURNS trigger AS $$
        BEGIN
            IF NEW.assessment_mode IS DISTINCT FROM OLD.assessment_mode THEN
                RAISE EXCEPTION 'assessment_mode is immutable';
            END IF;
            RETURN NEW;
        END $$ LANGUAGE plpgsql;
        """)
        op.execute("ALTER TABLE assessments ENABLE TRIGGER assessment_binding_immutable")
