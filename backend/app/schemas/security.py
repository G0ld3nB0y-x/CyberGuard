import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.assets import AssetTypeLit
from app.schemas.common import ORM

LevelLit = Literal["good", "fair", "poor", "critical", "unmeasured"]


class AssetScoreOut(BaseModel):
    asset_id: uuid.UUID
    value: str
    type: AssetTypeLit
    score: int
    last_measured_at: datetime | None
    open_by_severity: dict[str, int]


class ScoreOut(BaseModel):
    score: int | None
    level: LevelLit
    assets_measured: int
    assets_verified: int
    oldest_measure_days: int | None
    accepted_risk_count: int
    open_by_severity: dict[str, int]
    per_asset: list[AssetScoreOut]
    method_version: str
    weights: dict[str, int]
    confidence_factor: dict[str, float]


class HistoryPoint(BaseModel):
    at: datetime
    score: int
    open_total: int


class WeekPoint(BaseModel):
    week_start: date
    new: int
    resolved: int


class ActionOut(BaseModel):
    check_id: str
    title: str
    severity: str
    count: int
    assets: list[str]
    remediation: str
    score_gain: int


class OverviewOut(BaseModel):
    score: ScoreOut
    history: list[HistoryPoint]
    weekly: list[WeekPoint]
    actions: list[ActionOut]


class ReportCreate(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    language: Literal["fr", "en"] | None = None
    asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    include_evidence: bool = True


class ReportOut(ORM):
    id: uuid.UUID
    title: str
    language: Literal["fr", "en"]
    status: str
    score: int | None
    size_bytes: int
    sha256: str | None
    parameters: dict
    created_at: datetime
    created_by: uuid.UUID | None
    error: str | None


class ReportList(BaseModel):
    items: list[ReportOut]
    total: int
    limit: int
    offset: int
