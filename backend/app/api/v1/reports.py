import hashlib
import logging
import re
import unicodedata
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session, defer

from app.api.deps import OrgContext, require_role
from app.core.config import get_settings
from app.core.rate_limit import RateLimit
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Report
from app.models.enums import Role
from app.schemas.security import ReportCreate, ReportList, ReportOut
from app.services.audit import audit
from app.services.report_pdf import build_pdf, fmt_dt
from app.services.reports import assemble

router = APIRouter(prefix="/organizations/{org_id}", tags=["reports"])
log = logging.getLogger("cyberguard.reports")
MAX_BYTES = 15_000_000


def _get(db: Session, ctx: OrgContext, report_id: uuid.UUID, with_content: bool = False) -> Report:
    stmt = select(Report).where(Report.id == report_id, Report.organization_id == ctx.org.id)
    if not with_content:
        stmt = stmt.options(defer(Report.content))
    report = db.scalar(stmt)
    if report is None:
        raise HTTPException(404, "Rapport introuvable")
    return report


@router.get("/reports", response_model=ReportList)
def list_reports(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
                 ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    base = select(Report).where(Report.organization_id == ctx.org.id)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.options(defer(Report.content)).order_by(Report.created_at.desc()).limit(limit).offset(offset)).all()
    return ReportList(items=[ReportOut.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


@router.post("/reports", response_model=ReportOut, status_code=201, dependencies=[Depends(RateLimit("report", 10, 60))])
def create_report(body: ReportCreate, request: Request, ctx: OrgContext = Depends(require_role(Role.ANALYST)),
                  db: Session = Depends(get_db)):
    s = get_settings()
    count = db.scalar(select(func.count()).select_from(Report).where(Report.organization_id == ctx.org.id)) or 0
    if count >= s.max_reports_per_org:
        raise HTTPException(409, "Nombre maximal de rapports atteint : supprimez d'anciens rapports")
    language = body.language or ("en" if ctx.org.default_locale == "en" else "fr")
    title = (body.title or "").strip() or (
        f"{'Rapport de sécurité' if language == 'fr' else 'Security report'} - {ctx.org.name} - {fmt_dt(utcnow(), language, ctx.org.timezone, True)}")
    data = assemble(db, ctx, body.asset_ids, language, title, body.include_evidence)
    try:
        pdf = build_pdf(data)
        if len(pdf) > MAX_BYTES:
            raise ValueError("report too large")
    except Exception:
        log.exception("report generation failed")
        raise HTTPException(500, "La génération du rapport a échoué") from None
    report = Report(organization_id=ctx.org.id, created_by=ctx.user.id, title=title[:200], language=language, status="ready",
                    parameters={"asset_ids": [str(a) for a in body.asset_ids] if body.asset_ids else None, "include_evidence": body.include_evidence,
                                "method_version": data.score.method_version},
                    score=data.score.score, size_bytes=len(pdf), sha256=hashlib.sha256(pdf).hexdigest(), content=pdf)
    db.add(report)
    db.flush()
    audit(db, "report.generated", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="report", target_id=report.id,
          details={"language": language, "score": data.score.score, "scope": "partial" if body.asset_ids else "all"})
    db.commit()
    return ReportOut.model_validate(report)


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: uuid.UUID, ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    return ReportOut.model_validate(_get(db, ctx, report_id))


@router.get("/reports/{report_id}/download")
def download_report(report_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require_role(Role.VIEWER)),
                    db: Session = Depends(get_db)):
    report = _get(db, ctx, report_id, with_content=True)
    if not report.content:
        raise HTTPException(404, "Fichier du rapport indisponible")
    slug = unicodedata.normalize("NFKD", ctx.org.slug).encode("ascii", "ignore").decode()
    name = re.sub(r"[^a-z0-9-]+", "-", f"cyberguard-rapport-{slug}-{report.created_at:%Y%m%d}".lower()).strip("-") + ".pdf"
    audit(db, "report.downloaded", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="report", target_id=report.id)
    db.commit()
    return Response(report.content, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'"})


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(report_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require_role(Role.ADMIN)),
                  db: Session = Depends(get_db)):
    report = _get(db, ctx, report_id)
    audit(db, "report.deleted", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="report", target_id=report.id)
    db.delete(report)
    db.commit()
