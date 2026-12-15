import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, require_role
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Asset, Finding, Scan
from app.models.enums import Role
from app.schemas.scans import FindingList, FindingOut, FindingUpdate, SecuritySummary
from app.schemas.security import OverviewOut
from app.services import scoring
from app.services.audit import audit
from app.services.scan_results import SEVERITIES

router = APIRouter(prefix="/organizations/{org_id}", tags=["findings"])
_SEV_ORDER = case(*[(Finding.severity == s, i) for i, s in enumerate(SEVERITIES)], else_=9)


def _out(f: Finding, a: Asset) -> FindingOut:
    out = FindingOut.model_validate({**{k: getattr(f, k) for k in FindingOut.model_fields if hasattr(f, k)},
                                     "ref": "CG-" + f.id.hex[:8].upper(), "asset_value": a.value, "asset_type": a.type})
    return out


@router.get("/security/summary", response_model=SecuritySummary)
def security_summary(ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    org = ctx.org.id
    rows = db.execute(select(Finding.severity, func.count()).where(
        Finding.organization_id == org, Finding.status.in_(["open", "in_progress"])).group_by(Finding.severity)).all()
    by_sev = dict.fromkeys(SEVERITIES, 0) | {s: n for s, n in rows}
    resolved = db.scalar(select(func.count()).select_from(Finding).where(Finding.organization_id == org, Finding.status == "resolved")) or 0
    active = db.scalar(select(func.count()).select_from(Scan).where(Scan.organization_id == org, Scan.status.in_(["queued", "running"]))) or 0
    total = db.scalar(select(func.count()).select_from(Scan).where(Scan.organization_id == org)) or 0
    last = db.scalar(select(Scan).where(Scan.organization_id == org, Scan.status.in_(["completed", "partial"])).order_by(Scan.finished_at.desc()).limit(1))
    return SecuritySummary(open_by_severity=by_sev, open_total=sum(by_sev.values()), resolved_total=resolved, active_scans=active,
                           scans_total=total, last_scan_at=last.finished_at if last else None, last_scan_status=last.status if last else None)


@router.get("/security/overview", response_model=OverviewOut)
def security_overview(ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    inp = scoring.load_inputs(db, ctx.org.id)
    return OverviewOut(score=scoring.compute(db, ctx.org.id, inp=inp), history=scoring.history(db, ctx.org.id),
                       weekly=scoring.weekly(db, ctx.org.id), actions=scoring.recommended_actions(inp))


@router.get("/findings", response_model=FindingList)
def list_findings(
    severity: str | None = Query(None, pattern="^(critical|high|medium|low|info)$"),
    status: str | None = Query(None, pattern="^(open|in_progress|resolved|accepted_risk|false_positive|active)$"),
    category: str | None = Query(None, pattern="^(dns|tls|ports)$"), asset_id: uuid.UUID | None = None,
    q: str | None = Query(None, max_length=100), limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0),
    ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db),
):
    stmt = select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id).where(Finding.organization_id == ctx.org.id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status == "active":
        stmt = stmt.where(Finding.status.in_(["open", "in_progress"]))
    elif status:
        stmt = stmt.where(Finding.status == status)
    if category:
        stmt = stmt.where(Finding.category == category)
    if asset_id:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(Finding.title).like(like), func.lower(Asset.value).like(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(stmt.order_by(_SEV_ORDER, Finding.last_seen_at.desc()).limit(limit).offset(offset)).all()
    return FindingList(items=[_out(f, a) for f, a in rows], total=total, limit=limit, offset=offset)


def _one(db: Session, ctx: OrgContext, fid: uuid.UUID):
    row = db.execute(select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.id == fid, Finding.organization_id == ctx.org.id)).first()
    if row is None:
        raise HTTPException(404, "Constat introuvable")
    return row


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    return _out(*_one(db, ctx, finding_id))


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(finding_id: uuid.UUID, body: FindingUpdate, request: Request,
                   ctx: OrgContext = Depends(require_role(Role.ANALYST)), db: Session = Depends(get_db)):
    f, a = _one(db, ctx, finding_id)
    if body.status is not None and body.status != f.status:
        note = (body.status_note or "").strip()
        if body.status in ("accepted_risk", "false_positive") and len(note) < 3:
            raise HTTPException(422, "Une justification est obligatoire pour ce statut")
        previous = f.status
        f.status, f.status_note = body.status, note or None
        f.resolved_at = utcnow() if body.status == "resolved" else None
        audit(db, "finding.status_changed", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="finding",
              target_id=f.id, details={"from": previous, "to": body.status, "note": note[:200]})
    elif body.status_note is not None:
        f.status_note = body.status_note.strip() or None
    db.commit()
    return _out(f, a)
