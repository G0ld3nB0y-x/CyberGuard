import uuid
from datetime import datetime
from zoneinfo import available_timezones

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.enums import Role

_TZ = available_timezones()


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Message(BaseModel):
    message: str


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)
    full_name: str = Field(min_length=1, max_length=200)
    organization_name: str | None = Field(default=None, min_length=2, max_length=200)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class TokenIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


class EmailIn(BaseModel):
    email: EmailStr


class ResetPasswordIn(TokenIn):
    new_password: str = Field(max_length=128)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(max_length=128)


class UserOut(ORM):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    locale: str
    is_platform_admin: bool
    email_verified: bool = False
    mfa_enabled: bool = False
    created_at: datetime


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    locale: str | None = Field(default=None, pattern="^(fr|en)$")


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    user: UserOut


class OrgCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    timezone: str = "Africa/Dakar"
    default_locale: str = Field(default="fr", pattern="^(fr|en)$")
    currency: str = Field(default="XOF", pattern="^(XOF|EUR)$")

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        if v not in _TZ:
            raise ValueError("Fuseau horaire inconnu")
        return v


class OrgUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    timezone: str | None = None
    default_locale: str | None = Field(default=None, pattern="^(fr|en)$")
    currency: str | None = Field(default=None, pattern="^(XOF|EUR)$")

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str | None) -> str | None:
        if v is not None and v not in _TZ:
            raise ValueError("Fuseau horaire inconnu")
        return v


class OrgOut(ORM):
    id: uuid.UUID
    name: str
    slug: str
    timezone: str
    default_locale: str
    currency: str
    created_at: datetime
    role: Role | None = None


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    role: Role
    joined_at: datetime


class InviteIn(BaseModel):
    email: EmailStr
    role: Role = Role.VIEWER


class RoleUpdate(BaseModel):
    role: Role


class InvitationOut(ORM):
    id: uuid.UUID
    email: EmailStr
    role: Role
    expires_at: datetime
    accepted_at: datetime | None
    created_at: datetime


class AuditOut(ORM):
    id: uuid.UUID
    action: str
    actor_user_id: uuid.UUID | None
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict | None
    created_at: datetime
