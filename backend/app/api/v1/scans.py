import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, require_role
from app.core.rate_limit import RateLimit
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Asset, Scan, ScanTarget
from app.models.enums import Role
from app.schemas.scans import ScanCreate, ScanList, ScanOut, TargetOut
from app.services.audit import audit
from app.services.scan_results import fail_scan
from app.services.scans import create_scan, reap_stuck

router = APIRouter(prefix="/organizations/{org_id}", tags=["scans"])


def _scan_out(db: Session, scan: Scan, *, detail: bool) -> ScanOut:
    rows = db.execute(select(ScanTarget, Asset).join(Asset, Asset.id == ScanTarget.asset_id)
                      .where(ScanTarget.scan_id == scan.id).order_by(Asset.value)).all()
    out = ScanOut.model_validate(scan)
    out.target_count = len(rows)
    out.asset_values = [a.value for _, a in rows][:5]
    if detail:
        out.targets = [TargetOut(id=t.id, asset_id=a.id, asset_value=a.value, asset_type=a.type, status=t.status, error=t.error,
                                 notes=t.notes, ran=t.ran, results=t.results, diff=t.diff, finished_at=t.finished_at) for t, a in rows]
    return out


def _get(db: Session, ctx: OrgContext, scan_id: uuid.UUID) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == ctx.org.id))
    if scan is None:
        raise HTTPException(404, "Analyse introuvable")
    return scan


@router.post("/scans", response_model=ScanOut, status_code=202, dependencies=[Depends(RateLimit("scan", 10, 60))])
def start_scan(body: ScanCreate, request: Request, background: BackgroundTasks,
               ctx: OrgContext = Depends(require_role(Role.ANALYST)), db: Session = Depends(get_db)):
    scan = create_scan(db, ctx, body.asset_ids, body.profile, request, background)
    return _scan_out(db, scan, detail=True)


@router.get("/scans", response_model=ScanList)
def list_scans(asset_id: uuid.UUID | None = None, status: str | None = Query(None, max_length=16),
               limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
               ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    reap_stuck(db, ctx.org.id)
    stmt = select(Scan).where(Scan.organization_id == ctx.org.id)
    if status:
        stmt = stmt.where(Scan.status == status)
    if asset_id:
        stmt = stmt.where(Scan.id.in_(select(ScanTarget.scan_id).where(ScanTarget.asset_id == asset_id)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    scans = db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
    return ScanList(items=[_scan_out(db, s, detail=False) for s in scans], total=total, limit=limit, offset=offset)


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    reap_stuck(db, ctx.org.id)
    return _scan_out(db, _get(db, ctx, scan_id), detail=True)


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require_role(Role.ANALYST)),
                db: Session = Depends(get_db)):
    scan = _get(db, ctx, scan_id)
    if scan.status in ("queued", "running"):
        # Results arriving later are ignored (finalize only processes non-terminal scans).
        scan.status, scan.finished_at, scan.error = "cancelled", utcnow(), "Annulée par l'utilisateur"
        for t in db.scalars(select(ScanTarget).where(ScanTarget.scan_id == scan.id, ScanTarget.status == "pending")):
            t.status, t.error, t.finished_at = "failed", "Annulée", utcnow()
        audit(db, "scan.cancelled", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="scan", target_id=scan.id)
        db.commit()
    return _scan_out(db, scan, detail=True)


__all__ = ["router", "fail_scan"]
