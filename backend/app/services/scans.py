import uuid
from datetime import timedelta

from fastapi import BackgroundTasks, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, as_utc
from app.core.config import get_settings
from app.db.base import utcnow
from app.models import Asset, Scan, ScanTarget
from app.models.enums import PROFILE_RANK
from app.services import dispatch as dispatcher
from app.services.audit import audit
from app.services.authz import effective_map
from app.services.scan_results import fail_scan


def reap_stuck(db: Session, org_id: uuid.UUID) -> None:
    """A worker that died must not leave a scan 'running' forever."""
    limit = utcnow() - timedelta(minutes=get_settings().scan_stuck_minutes)
    for scan in db.scalars(select(Scan).where(Scan.organization_id == org_id, Scan.status.in_(["queued", "running"]))):
        if as_utc(scan.created_at) < limit:
            fail_scan(db, scan, "Délai dépassé : le worker d'analyse n'a pas répondu")


def _validate_request(db: Session, ctx: OrgContext, assets: list[Asset], profile: str, auth: dict) -> None:
    s = get_settings()
    problems = []
    for a in assets:
        eff = auth[a.id]
        if eff["state"] != "verified":
            problems.append(f"{a.value} : propriété non vérifiée ({eff['state']})")
            continue
        cap = (eff["scope"] or {}).get("max_profile", "standard")
        if PROFILE_RANK[profile] > PROFILE_RANK[cap]:
            problems.append(f"{a.value} : l'autorisation est limitée au profil « {cap} »")
    cooldown = utcnow() - timedelta(minutes=s.scan_cooldown_minutes)
    recent = db.scalars(select(ScanTarget.asset_id).join(Scan, Scan.id == ScanTarget.scan_id).where(
        ScanTarget.organization_id == ctx.org.id, ScanTarget.asset_id.in_([a.id for a in assets]),
        Scan.created_at > cooldown, Scan.status != "cancelled")).all()
    by_id = {a.id: a for a in assets}
    for aid in set(recent):
        problems.append(f"{by_id[aid].value} : analysé il y a moins de {s.scan_cooldown_minutes} minutes")
    if problems:
        raise HTTPException(422, "Analyse refusée — " + " ; ".join(problems[:5]))


def build_job(scan: Scan, targets: list[tuple[ScanTarget, Asset]], verified_ips: list[str]) -> dict:
    s = get_settings()
    now = utcnow()
    return {
        "scan_id": str(scan.id),
        "not_after": (now + timedelta(minutes=s.scan_job_ttl_minutes)).timestamp(),
        "nameservers": [r.strip() for r in s.dns_resolvers.split(",") if r.strip()],
        "targets": [{
            "target_id": str(t.id), "asset_type": a.type, "value": a.value, "profile": scan.profile,
            # Port scans may only ever touch IPs the organization itself registered AND verified.
            "port_scan_ips": [a.value] if a.type == "ip" else verified_ips,
        } for t, a in targets],
    }


def create_scan(db: Session, ctx: OrgContext, asset_ids: list[uuid.UUID], profile: str,
                request: Request, background: BackgroundTasks) -> Scan:
    s = get_settings()
    ids = list(dict.fromkeys(asset_ids))
    if len(ids) > s.max_targets_per_scan:
        raise HTTPException(422, f"Maximum {s.max_targets_per_scan} actifs par analyse")
    assets = list(db.scalars(select(Asset).where(Asset.organization_id == ctx.org.id, Asset.id.in_(ids))))
    if len(assets) != len(ids):
        raise HTTPException(404, "Actif introuvable")
    reap_stuck(db, ctx.org.id)
    active = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.organization_id == ctx.org.id, Scan.status.in_(["queued", "running"]))) or 0
    if active >= s.max_active_scans_per_org:
        raise HTTPException(429, "Trop d'analyses en cours : attendez qu'une analyse se termine")
    all_ips = list(db.scalars(select(Asset).where(Asset.organization_id == ctx.org.id, Asset.type == "ip")))
    auth = effective_map(db, ctx.org.id, assets + all_ips)
    _validate_request(db, ctx, assets, profile, auth)

    now = utcnow()
    scan = Scan(organization_id=ctx.org.id, requested_by=ctx.user.id, profile=profile, status="running", started_at=now)
    db.add(scan)
    db.flush()
    pairs = []
    for a in assets:
        t = ScanTarget(organization_id=ctx.org.id, scan_id=scan.id, asset_id=a.id, status="pending", created_at=now)
        db.add(t)
        pairs.append((t, a))
    db.flush()
    job = build_job(scan, pairs, [ip.value for ip in all_ips if auth[ip.id]["state"] == "verified"])
    audit(db, "scan.requested", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="scan",
          target_id=scan.id, details={"profile": profile, "assets": [a.value for a in assets][:10]})
    db.commit()
    try:
        dispatcher.dispatch(str(scan.id), job, background)
    except Exception:
        fail_scan(db, scan, "File d'attente des analyses indisponible")
        raise HTTPException(503, "Le service d'analyse est momentanément indisponible") from None
    return scan
