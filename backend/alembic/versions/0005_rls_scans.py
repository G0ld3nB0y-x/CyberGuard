"""row-level security for scans, scan targets and findings

Revision ID: 0005
Revises: 0004
"""
from alembic import op

from app.db.rls import rls_down_statements, rls_statements

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None
TABLES = ["scans", "scan_targets", "findings"]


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
