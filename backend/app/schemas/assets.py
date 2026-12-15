import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.common import ORM

AssetTypeLit = Literal["domain", "subdomain", "ip", "web_app"]
MethodLit = Literal["dns_txt", "http_file", "manual"]


class AssetCreate(BaseModel):
    type: AssetTypeLit
    value: str = Field(min_length=1, max_length=300)
    label: str | None = Field(default=None, max_length=200)
    group_name: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("label", "group_name", "notes")
    @classmethod
    def _blank_to_none(cls, v: str | None) -> str | None:
        return (v or "").strip() or None


class AssetUpdate(BaseModel):
    label: str | None = Field(default=None, max_length=200)
    group_name: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default=None, max_length=2000)


class Scope(BaseModel):
    max_profile: Literal["light", "standard", "advanced"] = "standard"
    include_subdomains: bool = False


class ManualIn(BaseModel):
    signatory: str = Field(min_length=2, max_length=200)
    reference: str = Field(min_length=2, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)
    attestation: bool


class AuthorizationCreate(BaseModel):
    method: MethodLit
    scope: Scope = Scope()
    valid_days: int = Field(default=365, ge=1, le=730)
    manual: ManualIn | None = None


class EffectiveAuth(BaseModel):
    state: Literal["verified", "pending", "expired", "unverified"]
    source: Literal["direct", "inherited"] | None = None
    method: MethodLit | None = None
    expires_at: datetime | None = None
    scope: Scope | None = None
    parent: str | None = None


class AssetOut(ORM):
    id: uuid.UUID
    type: AssetTypeLit
    value: str
    label: str | None
    group_name: str | None
    notes: str | None
    created_at: datetime
    updated_at: datetime
    authorization: EffectiveAuth


class AssetList(BaseModel):
    items: list[AssetOut]
    total: int
    limit: int
    offset: int


class AssetSummary(BaseModel):
    total: int
    by_type: dict[str, int]
    verified: int
    pending: int
    expired: int
    unverified: int
    groups: list[str]


class AuthorizationOut(ORM):
    id: uuid.UUID
    method: MethodLit
    status: Literal["pending", "verified", "revoked"]
    state: Literal["verified", "pending", "expired", "revoked", "challenge_expired"]
    created_at: datetime
    verified_at: datetime | None
    expires_at: datetime | None
    challenge_expires_at: datetime | None
    scope: Scope
    instructions: dict | None = None
    manual_signatory: str | None = None
    manual_reference: str | None = None
    last_checked_at: datetime | None
    last_error: str | None


class HistoryEntry(ORM):
    id: uuid.UUID
    action: str
    actor_user_id: uuid.UUID | None
    details: dict | None
    created_at: datetime
