"""Scope canary marker uniqueness to the project instead of the whole platform.

Revision ID: 0004
Revises: 0003
"""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("canary_resources") as batch:
        batch.drop_constraint("uq_canary_resources_marker", type_="unique")
        batch.create_unique_constraint("uq_canary_resources_project_id", ["project_id", "marker"])


def downgrade() -> None:
    with op.batch_alter_table("canary_resources") as batch:
        batch.drop_constraint("uq_canary_resources_project_id", type_="unique")
        batch.create_unique_constraint("uq_canary_resources_marker", ["marker"])
