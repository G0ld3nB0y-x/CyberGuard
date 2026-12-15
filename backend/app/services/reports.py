import uuid
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, as_utc
from app.core.config import get_settings
from app.db.base import utcnow
from app.models import Asset, Finding, Scan, ScanTarget
from app.services import scoring
from app.services.authz import effective_map
from app.services.report_pdf import AssetRow, FindingRow, ReportData
from app.services.scoring import SEV_RANK


def assemble(db: Session, ctx: OrgContext, asset_ids: list[uuid.UUID] | None, language: str, title: str, include_evidence: bool) -> ReportData:
    org = ctx.org
    assets = list(db.scalars(select(Asset).where(Asset.organization_id == org.id).order_by(Asset.type, Asset.value)))
    if asset_ids is not None:
        wanted = set(asset_ids)
        assets = [a for a in assets if a.id in wanted]
        if len(assets) != len(wanted):
            raise HTTPException(404, "Actif introuvable")
    if not assets:
        raise HTTPException(422, "Aucun actif dans le périmètre du rapport")
    ids = [a.id for a in assets]
    inp = scoring.load_inputs(db, org.id, ids if asset_ids is not None else None)
    score = scoring.compute(db, org.id, inp=inp)
    if score.score is None:
        raise HTTPException(422, "Aucune analyse terminée sur ce périmètre : lancez une analyse avant de générer un rapport")

    eff = effective_map(db, org.id, assets)
    per_score = {s.asset_id: s.score for s in score.per_asset}
    last: dict[uuid.UUID, tuple] = {}
    for tgt, scan in db.execute(select(ScanTarget, Scan).join(Scan, Scan.id == ScanTarget.scan_id).where(
            ScanTarget.organization_id == org.id, ScanTarget.asset_id.in_(ids), ScanTarget.status.in_(["completed", "partial"]))
            .order_by(ScanTarget.finished_at.desc())).all():
        last.setdefault(tgt.asset_id, (tgt.finished_at, scan.profile))
    rows = [AssetRow(value=a.value, type=a.type, state=eff[a.id]["state"], method=eff[a.id]["method"], expires_at=eff[a.id]["expires_at"],
                     last_scan_at=last.get(a.id, (None, None))[0], profile=last.get(a.id, (None, None))[1], score=per_score.get(a.id)) for a in assets]

    by_id = {a.id: a for a in assets}
    findings = list(db.scalars(select(Finding).where(Finding.organization_id == org.id, Finding.asset_id.in_(ids))))

    def row(f: Finding) -> FindingRow:
        return FindingRow(ref="CG-" + f.id.hex[:8].upper(), title=f.title, severity=f.severity, confidence=f.confidence, status=f.status,
                          asset=by_id[f.asset_id].value, category=f.category, check_id=f.check_id, description=f.description, impact=f.impact,
                          remediation=f.remediation, evidence=f.evidence or {}, first_detected_at=as_utc(f.first_detected_at), status_note=f.status_note)

    active = sorted([f for f in findings if f.status in ("open", "in_progress")], key=lambda f: (-SEV_RANK[f.severity], f.last_seen_at.timestamp() * -1))
    cutoff = utcnow() - timedelta(days=30)
    counts = dict.fromkeys(("open", "in_progress", "resolved", "accepted_risk", "false_positive"), 0)
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    return ReportData(
        org_name=org.name, title=title, language=language, timezone=org.timezone, generated_at=utcnow(), requested_by=ctx.user.full_name,
        score=score, assets=rows, active=[row(f) for f in active], accepted=[row(f) for f in findings if f.status == "accepted_risk"],
        status_counts=counts, actions=scoring.recommended_actions(inp), history=[] if asset_ids is not None else scoring.history(db, org.id),
        partial_scope=asset_ids is not None, new_30d=sum(1 for f in findings if as_utc(f.first_detected_at) >= cutoff),
        resolved_30d=sum(1 for f in findings if f.resolved_at and as_utc(f.resolved_at) >= cutoff),
        include_evidence=include_evidence, max_findings=get_settings().report_max_findings,
    )
