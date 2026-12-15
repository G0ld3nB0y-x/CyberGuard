"""Contract with the scanner worker. The scanner is treated as LESS trusted than the application
(it parses hostile network data), so everything it returns is validated, typed and size-capped."""
import json
from typing import Literal

from pydantic import BaseModel, Field, field_validator

Category = Literal["dns", "tls", "ports"]


def _cap(value, limit: int, what: str):
    if len(json.dumps(value, default=str)) > limit:
        raise ValueError(f"{what} too large")
    return value


class FindingIn(BaseModel):
    check_id: str = Field(max_length=80, pattern=r"^[a-z0-9_.]+$")
    category: Category
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: Literal["confirmed", "likely"]
    title: str = Field(max_length=200)
    description: str = Field(max_length=2000)
    impact: str = Field(max_length=2000)
    remediation: str = Field(max_length=2000)
    evidence: dict = Field(default_factory=dict)
    discriminator: str = Field(default="", max_length=100)
    references: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("evidence")
    @classmethod
    def _ev(cls, v):
        return _cap(v, 4000, "evidence")

    @field_validator("references")
    @classmethod
    def _refs(cls, v):
        return [r[:300] for r in v if r.startswith(("https://", "http://"))]


class TargetIn(BaseModel):
    target_id: str = Field(max_length=40)
    status: Literal["completed", "partial", "failed"]
    error: str | None = Field(default=None, max_length=300)
    ran: list[Category] = Field(default_factory=list, max_length=3)
    results: dict = Field(default_factory=dict)
    findings: list[FindingIn] = Field(default_factory=list, max_length=200)
    notes: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("results")
    @classmethod
    def _res(cls, v):
        return _cap(v, 200_000, "results")

    @field_validator("notes")
    @classmethod
    def _notes(cls, v):
        return [n[:200] for n in v]


class ScannerResult(BaseModel):
    scan_id: str = Field(max_length=40)
    targets: list[TargetIn] = Field(max_length=50)
