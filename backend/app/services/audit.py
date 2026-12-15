import uuid

from fastapi import Request
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import AuditLog


def audit(
    db: Session, action: str, *, request: Request | None = None,
    actor_id: uuid.UUID | None = None, org_id: uuid.UUID | None = None,
    target_type: str | None = None, target_id: object | None = None, details: dict | None = None,
) -> None:
    db.add(AuditLog(
        organization_id=org_id, actor_user_id=actor_id, action=action,
        target_type=target_type, target_id=str(target_id) if target_id else None,
        ip_address=(request.client.host if request and request.client else None),
        details=details, created_at=utcnow(),
    ))
