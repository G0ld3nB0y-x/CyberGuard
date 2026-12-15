"""Security score: transparent, deterministic, and based ONLY on what was really measured.

method v1
  penalty of a finding = weight(severity) x factor(confidence)         (open / in-progress findings only)
  asset score          = max(0, 100 - sum of its penalties)
  organization score   = 0.5 x average(asset scores) + 0.5 x lowest asset score
                         (the weakest asset counts as much as all others together: it cannot hide in an average)
Assets that were never analysed are NOT counted as 100: they are simply "not measured", and the coverage
(measured / verified) is always shown next to the score. Resolved findings, false positives and accepted risks
are excluded from the penalty; the number of accepted risks is always reported alongside the score.
"""
import uuid
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import as_utc
from app.db.base import utcnow
from app.models import Asset, Finding, ScanTarget, ScoreSnapshot
from app.schemas.security import ActionOut, AssetScoreOut, HistoryPoint, ScoreOut, WeekPoint
from app.services.authz import effective_map

METHOD_VERSION = "v1"
WEIGHTS = {"critical": 30, "high": 15, "medium": 6, "low": 2, "info": 0}
CONFIDENCE = {"confirmed": 1.0, "likely": 0.5}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: len(SEV_ORDER) - i for i, s in enumerate(SEV_ORDER)}


def _round(x: float) -> int:
    return int(x + 0.5)


def level_for(score: int | None) -> str:
    if score is None:
        return "unmeasured"
    return "good" if score >= 80 else "fair" if score >= 60 else "poor" if score >= 40 else "critical"


@dataclass
class Lite:
    asset_id: uuid.UUID
    check_id: str
    severity: str
    confidence: str
    title: str
    remediation: str


@dataclass
class Inputs:
    measured: dict[uuid.UUID, tuple[str, str, object]] = field(default_factory=dict)  # id -> (value, type, last_measured_at)
    findings: list[Lite] = field(default_factory=list)
    verified_assets: int = 0
    accepted_risk: int = 0


def penalty(f: Lite) -> float:
    return WEIGHTS.get(f.severity, 0) * CONFIDENCE.get(f.confidence, 1.0)


def asset_scores(inp: Inputs, exclude_check: str | None = None) -> dict[uuid.UUID, int]:
    total: dict[uuid.UUID, float] = dict.fromkeys(inp.measured, 0.0)
    for f in inp.findings:
        if f.asset_id in total and f.check_id != exclude_check:
            total[f.asset_id] += penalty(f)
    return {a: max(0, _round(100 - p)) for a, p in total.items()}


def org_score(inp: Inputs, exclude_check: str | None = None) -> int | None:
    scores = list(asset_scores(inp, exclude_check).values())
    if not scores:
        return None
    return _round(0.5 * (sum(scores) / len(scores)) + 0.5 * min(scores))


def load_inputs(db: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID] | None = None) -> Inputs:
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.organization_id == org_id))}
    if asset_ids is not None:
        assets = {k: v for k, v in assets.items() if k in set(asset_ids)}
    inp = Inputs()
    eff = effective_map(db, org_id, list(assets.values()))
    inp.verified_assets = sum(1 for a in assets if eff[a]["state"] == "verified")
    rows = db.execute(select(ScanTarget.asset_id, ScanTarget.ran, ScanTarget.finished_at).where(
        ScanTarget.organization_id == org_id, ScanTarget.status.in_(["completed", "partial"]))
        .order_by(ScanTarget.finished_at.desc()).limit(20000)).all()
    for asset_id, ran, finished in rows:
        if asset_id in assets and asset_id not in inp.measured and ran:   # a scan where nothing ran measures nothing
            inp.measured[asset_id] = (assets[asset_id].value, assets[asset_id].type, finished)
    if inp.measured:
        ids = list(inp.measured)
        for f in db.scalars(select(Finding).where(Finding.organization_id == org_id, Finding.asset_id.in_(ids),
                                                  Finding.status.in_(["open", "in_progress"]))):
            inp.findings.append(Lite(f.asset_id, f.check_id, f.severity, f.confidence, f.title, f.remediation))
        inp.accepted_risk = len(db.scalars(select(Finding.id).where(
            Finding.organization_id == org_id, Finding.asset_id.in_(ids), Finding.status == "accepted_risk")).all())
    return inp


def compute(db: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID] | None = None, inp: Inputs | None = None) -> ScoreOut:
    inp = inp or load_inputs(db, org_id, asset_ids)
    per = asset_scores(inp)
    by_sev = dict.fromkeys(SEV_ORDER, 0)
    per_sev: dict[uuid.UUID, dict[str, int]] = {a: dict.fromkeys(SEV_ORDER, 0) for a in inp.measured}
    for f in inp.findings:
        by_sev[f.severity] += 1
        per_sev[f.asset_id][f.severity] += 1
    now = utcnow()
    ages = [(now - as_utc(m[2])).days for m in inp.measured.values() if m[2]]
    score = org_score(inp)
    return ScoreOut(
        score=score, level=level_for(score), assets_measured=len(inp.measured), assets_verified=inp.verified_assets,  # type: ignore[arg-type]
        oldest_measure_days=max(ages) if ages else None, accepted_risk_count=inp.accepted_risk, open_by_severity=by_sev,
        per_asset=sorted([AssetScoreOut(asset_id=a, value=inp.measured[a][0], type=inp.measured[a][1], score=s,  # type: ignore[arg-type]
                                        last_measured_at=inp.measured[a][2], open_by_severity=per_sev[a]) for a, s in per.items()],  # type: ignore[arg-type]
                         key=lambda x: (x.score, x.value)),
        method_version=METHOD_VERSION, weights=WEIGHTS, confidence_factor=CONFIDENCE,
    )


def recommended_actions(inp: Inputs, limit: int = 8) -> list[ActionOut]:
    """Fix-this-first list: one kind of problem across all assets, ranked by the score points it would win."""
    base = org_score(inp)
    if base is None:
        return []
    groups: dict[str, list[Lite]] = {}
    for f in inp.findings:
        groups.setdefault(f.check_id, []).append(f)
    out = []
    for check_id, items in groups.items():
        after = org_score(inp, exclude_check=check_id) or 0
        top = max(items, key=lambda f: SEV_RANK[f.severity])
        out.append(ActionOut(check_id=check_id, title=top.title, severity=top.severity, count=len(items),
                             assets=sorted({inp.measured[f.asset_id][0] for f in items})[:10], remediation=top.remediation,
                             score_gain=after - base))
    out = [a for a in out if a.score_gain > 0 or a.severity in ("critical", "high")]
    return sorted(out, key=lambda a: (-a.score_gain, -SEV_RANK[a.severity], -a.count, a.check_id))[:limit]


def record_snapshot(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> None:
    db.flush()  # sessions run with autoflush off: make this scan's findings visible first
    sc = compute(db, org_id)
    if sc.score is None:
        return
    db.add(ScoreSnapshot(organization_id=org_id, scan_id=scan_id, score=sc.score, assets_measured=sc.assets_measured,
                         open_by_severity=sc.open_by_severity, created_at=utcnow()))


def history(db: Session, org_id: uuid.UUID, limit: int = 60) -> list[HistoryPoint]:
    rows = db.scalars(select(ScoreSnapshot).where(ScoreSnapshot.organization_id == org_id)
                      .order_by(ScoreSnapshot.created_at.desc()).limit(limit)).all()
    return [HistoryPoint(at=r.created_at, score=r.score, open_total=sum((r.open_by_severity or {}).values())) for r in reversed(rows)]


def weekly(db: Session, org_id: uuid.UUID, weeks: int = 12) -> list[WeekPoint]:
    today = utcnow().date()
    start = today - timedelta(days=today.weekday()) - timedelta(weeks=weeks - 1)
    buckets = {start + timedelta(weeks=i): [0, 0] for i in range(weeks)}

    def bucket(dt):
        d = as_utc(dt).date()
        return buckets.get(d - timedelta(days=d.weekday()))

    for f in db.scalars(select(Finding).where(Finding.organization_id == org_id)):
        b = bucket(f.first_detected_at)
        if b is not None:
            b[0] += 1
        if f.resolved_at:
            b = bucket(f.resolved_at)
            if b is not None:
                b[1] += 1
    return [WeekPoint(week_start=k, new=v[0], resolved=v[1]) for k, v in sorted(buckets.items())]
