"""row-level security for score snapshots and reports

Revision ID: 0007
Revises: 0006
"""
from alembic import op

from app.db.rls import rls_down_statements, rls_statements

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None
TABLES = ["score_snapshots", "reports"]


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for stmt in rls_statements(TABLES):
        op.execute(stmt)


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for stmt in rls_down_statements(TABLES):
        op.execute(stmt)
