import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_access_token
from app.db.session import get_db
from app.db.tenant import set_tenant
from app.models import Membership, Organization, User
from app.models.enums import ROLE_RANK, Role

bearer = HTTPBearer(auto_error=False)


def as_utc(dt: datetime | None) -> datetime | None:
    """SQLite drops tzinfo; PostgreSQL keeps it. Normalise so comparisons always work."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)
) -> User:
    unauthorized = HTTPException(401, "Authentification requise", headers={"WWW-Authenticate": "Bearer"})
    if creds is None:
        raise unauthorized
    user_id = decode_access_token(creds.credentials)
    if user_id is None:
        raise unauthorized
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized
    return user


@dataclass
class OrgContext:
    org: Organization
    membership: Membership
    user: User

    @property
    def role(self) -> Role:
        return Role(self.membership.role)


def get_org_context(
    org_id: uuid.UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> OrgContext:
    """Tenant isolation, application layer: the org is resolved ONLY through the caller's
    membership. A non-member gets 404, never revealing that the organization exists."""
    row = db.execute(
        select(Organization, Membership)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(Organization.id == org_id, Membership.user_id == user.id)
    ).first()
    if row is None:
        raise HTTPException(404, "Organisation introuvable")
    set_tenant(db, row[0].id)  # from here on PostgreSQL itself only exposes this tenant's rows
    return OrgContext(org=row[0], membership=row[1], user=user)


def require_role(minimum: Role):
    def checker(ctx: OrgContext = Depends(get_org_context)) -> OrgContext:
        if ROLE_RANK[ctx.role] < ROLE_RANK[minimum]:
            raise HTTPException(403, "Permissions insuffisantes")
        return ctx

    return checker


def can_assign(actor: Role, target: Role) -> bool:
    """Owners manage everyone; others only manage roles strictly below their own."""
    return actor == Role.OWNER or ROLE_RANK[target] < ROLE_RANK[actor]


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None
