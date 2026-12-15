from app.models import User
from app.schemas.common import UserOut


def to_user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id, email=user.email, full_name=user.full_name, locale=user.locale,
        is_platform_admin=user.is_platform_admin, email_verified=user.email_verified_at is not None,
        mfa_enabled=user.mfa_enabled, created_at=user.created_at,
    )
