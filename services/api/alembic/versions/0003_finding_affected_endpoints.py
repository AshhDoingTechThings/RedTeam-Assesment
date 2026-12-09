"""Record every affected URL on origin-scoped (site-wide) findings.

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("affected_endpoints", json_type, nullable=False, server_default="[]"))


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.drop_column("affected_endpoints")
