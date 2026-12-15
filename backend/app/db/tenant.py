"""Binds a database session to one tenant (see app/db/rls.py)."""
from sqlalchemy import event, text
from sqlalchemy.orm import Session

from app.db.rls import TENANT_ROLE

_KEY = "tenant_org"


def _apply(connection, org_id: str) -> None:
    if connection.dialect.name != "postgresql":
        return  # SQLite (tests only) has no RLS; application-level scoping still applies
    connection.execute(text(f"SET LOCAL ROLE {TENANT_ROLE}"))
    connection.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": org_id})


@event.listens_for(Session, "after_begin")
def _after_begin(session, transaction, connection):
    # Every new transaction of a tenant-bound session (e.g. after commit) is re-bound automatically.
    org_id = session.info.get(_KEY)
    if org_id:
        _apply(connection, org_id)


def set_tenant(db: Session, org_id) -> None:
    db.info[_KEY] = str(org_id)
    _apply(db.connection(), str(org_id))
