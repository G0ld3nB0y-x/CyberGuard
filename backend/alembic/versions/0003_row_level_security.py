"""PostgreSQL row-level security on tenant tables

Revision ID: 0003
Revises: 0002
"""
from alembic import op

from app.db.rls import rls_down_statements, rls_statements

TABLES = ["assets", "asset_authorizations"]  # frozen: this revision predates later tenant tables

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return  # SQLite (tests only) has no RLS
    for stmt in rls_statements(TABLES):
        op.execute(stmt)


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for stmt in rls_down_statements(TABLES):
        op.execute(stmt)
