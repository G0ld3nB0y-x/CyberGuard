import re
import secrets
import unicodedata

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Membership, Organization
from app.models.enums import Role


def unique_slug(db: Session, name: str) -> str:
    base = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    base = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")[:60] or "org"
    while True:
        slug = f"{base}-{secrets.token_hex(2)}"
        if db.scalar(select(Organization.id).where(Organization.slug == slug)) is None:
            return slug


def count_owners(db: Session, org_id) -> int:
    return db.scalar(select(func.count()).select_from(Membership).where(
        Membership.organization_id == org_id, Membership.role == Role.OWNER.value)) or 0
