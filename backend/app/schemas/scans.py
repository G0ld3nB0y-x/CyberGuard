import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.assets import AssetTypeLit
from app.schemas.common import ORM

ProfileLit = Literal["light", "standard", "advanced"]
SeverityLit = Literal["critical", "high", "medium", "low", "info"]
FindingStatusLit = Literal["open", "in_progress", "resolved", "accepted_risk", "false_positive"]


class ScanCreate(BaseModel):
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    profile: ProfileLit = "standard"


class TargetOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    asset_value: str
    asset_type: AssetTypeLit
    status: str
    error: str | None
    notes: list[str] | None
    ran: list[str] | None
    results: dict | None = None
    diff: dict | None
    finished_at: datetime | None


class ScanOut(ORM):
    id: uuid.UUID
    profile: ProfileLit
    status: str
    trigger: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    summary: dict
    target_count: int = 0
    asset_values: list[str] = []
    targets: list[TargetOut] | None = None


class ScanList(BaseModel):
    items: list[ScanOut]
    total: int
    limit: int
    offset: int


class FindingOut(ORM):
    id: uuid.UUID
    ref: str
    asset_id: uuid.UUID
    asset_value: str
    asset_type: AssetTypeLit
    scan_id: uuid.UUID | None
    check_id: str
    category: str
    title: str
    severity: SeverityLit
    confidence: Literal["confirmed", "likely"]
    status: FindingStatusLit
    status_note: str | None
    description: str
    impact: str
    remediation: str
    evidence: dict | None
    references: list[str] | None
    occurrences: int
    first_detected_at: datetime
    last_seen_at: datetime
    last_verified_at: datetime
    resolved_at: datetime | None


class FindingList(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class FindingUpdate(BaseModel):
    status: FindingStatusLit | None = None
    status_note: str | None = Field(default=None, max_length=500)


class SecuritySummary(BaseModel):
    open_by_severity: dict[str, int]
    open_total: int
    resolved_total: int
    active_scans: int
    scans_total: int
    last_scan_at: datetime | None
    last_scan_status: str | None
