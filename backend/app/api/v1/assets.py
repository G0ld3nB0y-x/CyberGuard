import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, as_utc, require_role
from app.core.config import get_settings
from app.core.rate_limit import RateLimit
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Asset, AssetAuthorization, AuditLog
from app.models.enums import Role
from app.schemas.assets import (
    AssetCreate,
    AssetList,
    AssetOut,
    AssetSummary,
    AssetUpdate,
    AuthorizationCreate,
    AuthorizationOut,
    HistoryEntry,
)
from app.services import verification
from app.services.audit import audit
from app.services.authz import effective_map
from app.services.targets import InvalidAsset, normalize

router = APIRouter(prefix="/organizations/{org_id}", tags=["assets"])
VIEWER, ANALYST, ADMIN = Role.VIEWER, Role.ANALYST, Role.ADMIN


def _get_asset(db: Session, ctx: OrgContext, asset_id: uuid.UUID) -> Asset:
    # Scoped by organization in the query AND by PostgreSQL RLS: a foreign id is simply "not found".
    asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.organization_id == ctx.org.id))
    if asset is None:
        raise HTTPException(404, "Actif introuvable")
    return asset


def _asset_out(asset: Asset, auth: dict) -> AssetOut:
    return AssetOut.model_validate({**{k: getattr(asset, k) for k in AssetOut.model_fields if k != "authorization"},
                                    "authorization": auth})


def _auth_state(a: AssetAuthorization) -> str:
    now = utcnow()
    if a.revoked_at is not None or a.status == "revoked":
        return "revoked"
    if a.status == "verified":
        return "expired" if a.expires_at and as_utc(a.expires_at) <= now else "verified"
    return "challenge_expired" if a.challenge_expires_at and as_utc(a.challenge_expires_at) <= now else "pending"


def _auth_out(asset: Asset, a: AssetAuthorization) -> AuthorizationOut:
    show = a.status == "pending" and a.method != "manual" and a.token
    return AuthorizationOut.model_validate({
        "id": a.id, "method": a.method, "status": a.status, "state": _auth_state(a), "created_at": a.created_at,
        "verified_at": a.verified_at, "expires_at": a.expires_at, "challenge_expires_at": a.challenge_expires_at,
        "scope": a.scope or {}, "instructions": verification.instructions(asset, a.method, a.token) if show else None,
        "manual_signatory": a.manual_signatory, "manual_reference": a.manual_reference,
        "last_checked_at": a.last_checked_at, "last_error": a.last_error,
    })


@router.get("/assets", response_model=AssetList)
def list_assets(
    type: str | None = None, q: str | None = Query(None, max_length=100), group: str | None = None,
    state: str | None = Query(None, pattern="^(verified|pending|expired|unverified)$"),
    limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0),
    ctx: OrgContext = Depends(require_role(VIEWER)), db: Session = Depends(get_db),
):
    stmt = select(Asset).where(Asset.organization_id == ctx.org.id)
    if type:
        stmt = stmt.where(Asset.type == type)
    if group:
        stmt = stmt.where(Asset.group_name == group)
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(Asset.value).like(like), func.lower(func.coalesce(Asset.label, "")).like(like)))
    assets = list(db.scalars(stmt.order_by(Asset.created_at.desc())))  # bounded by max_assets_per_org
    auth = effective_map(db, ctx.org.id, assets)
    if state:
        assets = [a for a in assets if auth[a.id]["state"] == state]
    page = assets[offset:offset + limit]
    return AssetList(items=[_asset_out(a, auth[a.id]) for a in page], total=len(assets), limit=limit, offset=offset)


@router.get("/assets/summary", response_model=AssetSummary)
def assets_summary(ctx: OrgContext = Depends(require_role(VIEWER)), db: Session = Depends(get_db)):
    assets = list(db.scalars(select(Asset).where(Asset.organization_id == ctx.org.id)))
    auth = effective_map(db, ctx.org.id, assets)
    count = lambda s: sum(1 for a in assets if auth[a.id]["state"] == s)  # noqa: E731
    by_type: dict[str, int] = {t: 0 for t in ("domain", "subdomain", "ip", "web_app")}
    for a in assets:
        by_type[a.type] += 1
    return AssetSummary(total=len(assets), by_type=by_type, verified=count("verified"), pending=count("pending"),
                        expired=count("expired"), unverified=count("unverified"),
                        groups=sorted({a.group_name for a in assets if a.group_name}))


@router.post("/assets", response_model=AssetOut, status_code=201)
def create_asset(body: AssetCreate, request: Request, ctx: OrgContext = Depends(require_role(ANALYST)),
                 db: Session = Depends(get_db)):
    try:
        target = normalize(body.type, body.value)
    except InvalidAsset as e:
        raise HTTPException(422, str(e)) from None
    total = db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == ctx.org.id)) or 0
    if total >= get_settings().max_assets_per_org:
        raise HTTPException(409, "Limite d'actifs atteinte pour cette organisation")
    asset = Asset(organization_id=ctx.org.id, type=body.type, value=target.value, label=body.label,
                  group_name=body.group_name, notes=body.notes, created_by=ctx.user.id)
    db.add(asset)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Cet actif existe déjà dans l'organisation") from None
    audit(db, "asset.created", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="asset",
          target_id=asset.id, details={"type": asset.type, "value": asset.value})
    db.commit()
    return _asset_out(asset, effective_map(db, ctx.org.id, [asset])[asset.id])


@router.get("/assets/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: uuid.UUID, ctx: OrgContext = Depends(require_role(VIEWER)), db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    return _asset_out(asset, effective_map(db, ctx.org.id, [asset])[asset.id])


@router.patch("/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: uuid.UUID, body: AssetUpdate, request: Request,
                 ctx: OrgContext = Depends(require_role(ANALYST)), db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(asset, k, (v or "").strip() or None)
    audit(db, "asset.updated", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="asset",
          target_id=asset.id, details={"fields": list(changes)})
    db.commit()
    return _asset_out(asset, effective_map(db, ctx.org.id, [asset])[asset.id])


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require_role(ADMIN)),
                 db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    audit(db, "asset.deleted", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="asset",
          target_id=asset.id, details={"type": asset.type, "value": asset.value})
    db.delete(asset)
    db.commit()


@router.get("/assets/{asset_id}/history", response_model=list[HistoryEntry])
def asset_history(asset_id: uuid.UUID, ctx: OrgContext = Depends(require_role(VIEWER)), db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    return db.scalars(select(AuditLog).where(
        AuditLog.organization_id == ctx.org.id, AuditLog.target_type == "asset", AuditLog.target_id == str(asset.id)
    ).order_by(AuditLog.created_at.desc()).limit(100)).all()


@router.get("/assets/{asset_id}/authorizations", response_model=list[AuthorizationOut])
def list_authorizations(asset_id: uuid.UUID, ctx: OrgContext = Depends(require_role(VIEWER)),
                        db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    rows = db.scalars(select(AssetAuthorization).where(AssetAuthorization.asset_id == asset.id,
                      AssetAuthorization.organization_id == ctx.org.id).order_by(AssetAuthorization.created_at.desc()))
    return [_auth_out(asset, a) for a in rows]


@router.post("/assets/{asset_id}/authorizations", response_model=AuthorizationOut, status_code=201)
def create_authorization(asset_id: uuid.UUID, body: AuthorizationCreate, request: Request,
                         ctx: OrgContext = Depends(require_role(ANALYST)), db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    if body.method not in verification.supported_methods(asset):
        raise HTTPException(422, "Cette méthode ne s'applique pas à ce type d'actif")
    if body.scope.include_subdomains and asset.type != "domain":
        raise HTTPException(422, "Seul un domaine peut couvrir ses sous-domaines")
    now = utcnow()
    a = AssetAuthorization(organization_id=ctx.org.id, asset_id=asset.id, method=body.method,
                           scope=body.scope.model_dump(), requested_by=ctx.user.id)
    if body.method == "manual":
        # A manual authorization is a legal attestation: restricted to administrators and fully recorded.
        if ctx.role not in (Role.ADMIN, Role.OWNER):
            raise HTTPException(403, "Seuls les administrateurs peuvent enregistrer une autorisation manuelle")
        if body.manual is None or not body.manual.attestation:
            raise HTTPException(422, "L'attestation d'autorisation est obligatoire")
        a.status, a.verified_at, a.expires_at = "verified", now, now + timedelta(days=body.valid_days)
        a.manual_signatory, a.manual_reference, a.manual_notes = (
            body.manual.signatory.strip(), body.manual.reference.strip(), body.manual.notes)
        action = "asset.manual_authorization"
    else:
        a.status, a.token = "pending", secrets.token_hex(16)
        a.challenge_expires_at = now + timedelta(days=get_settings().challenge_ttl_days)
        action = "asset.verification_requested"
        a.expires_at = None
    db.add(a)
    db.flush()
    # valid_days is applied when the proof is validated (see check endpoint); keep it in scope metadata.
    if body.method != "manual":
        a.scope = {**a.scope, "valid_days": body.valid_days}
    audit(db, action, request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="asset", target_id=asset.id,
          details={"method": body.method, "scope": body.scope.model_dump(),
                   **({"signatory": a.manual_signatory, "reference": a.manual_reference}
                      if body.method == "manual" else {})})
    db.commit()
    return _auth_out(asset, a)


@router.post("/assets/{asset_id}/authorizations/{auth_id}/check", response_model=AuthorizationOut,
             dependencies=[Depends(RateLimit("verify", 20, 60))])
def check_authorization(asset_id: uuid.UUID, auth_id: uuid.UUID, request: Request,
                        ctx: OrgContext = Depends(require_role(ANALYST)), db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    a = db.scalar(select(AssetAuthorization).where(AssetAuthorization.id == auth_id,
                  AssetAuthorization.asset_id == asset.id, AssetAuthorization.organization_id == ctx.org.id))
    if a is None:
        raise HTTPException(404, "Autorisation introuvable")
    state = _auth_state(a)
    if state != "pending":
        if state == "challenge_expired":
            raise HTTPException(409, "Ce défi a expiré : créez une nouvelle demande de vérification")
        return _auth_out(asset, a)
    now = utcnow()
    ok, error = (verification.check_dns if a.method == "dns_txt" else verification.check_http)(asset, a.token or "")
    a.last_checked_at, a.last_error = now, error
    if ok:
        days = int((a.scope or {}).get("valid_days", 365))
        a.status, a.verified_at, a.expires_at = "verified", now, now + timedelta(days=days)
        audit(db, "asset.verified", request=request, actor_id=ctx.user.id, org_id=ctx.org.id, target_type="asset",
              target_id=asset.id, details={"method": a.method})
    else:
        audit(db, "asset.verification_failed", request=request, actor_id=ctx.user.id, org_id=ctx.org.id,
              target_type="asset", target_id=asset.id, details={"method": a.method})
    db.commit()
    return _auth_out(asset, a)


@router.post("/assets/{asset_id}/authorizations/{auth_id}/revoke", response_model=AuthorizationOut)
def revoke_authorization(asset_id: uuid.UUID, auth_id: uuid.UUID, request: Request,
                         ctx: OrgContext = Depends(require_role(ADMIN)), db: Session = Depends(get_db)):
    asset = _get_asset(db, ctx, asset_id)
    a = db.scalar(select(AssetAuthorization).where(AssetAuthorization.id == auth_id,
                  AssetAuthorization.asset_id == asset.id, AssetAuthorization.organization_id == ctx.org.id))
    if a is None:
        raise HTTPException(404, "Autorisation introuvable")
    if a.revoked_at is None:
        a.status, a.revoked_at = "revoked", utcnow()
        audit(db, "asset.authorization_revoked", request=request, actor_id=ctx.user.id, org_id=ctx.org.id,
              target_type="asset", target_id=asset.id, details={"method": a.method})
        db.commit()
    return _auth_out(asset, a)
