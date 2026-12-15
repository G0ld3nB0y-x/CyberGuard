"""Effective scan authorization. Phase 3 scanners MUST call `is_scan_authorized` before any scan."""
import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import as_utc
from app.db.base import utcnow
from app.models import Asset, AssetAuthorization
from app.services.targets import host_of

DEFAULT_SCOPE = {"max_profile": "standard", "include_subdomains": False}


def _live(a: AssetAuthorization, now: datetime) -> bool:
    return a.status == "verified" and a.revoked_at is None and (a.expires_at is None or as_utc(a.expires_at) > now)


def _summary(state: str, a: AssetAuthorization | None = None, source: str | None = None, parent: str | None = None) -> dict:
    return {
        "state": state, "source": source, "method": a.method if a else None,
        "expires_at": a.expires_at if a else None, "scope": (a.scope or DEFAULT_SCOPE) if a else None,
        "parent": parent,
    }


def effective_map(db: Session, org_id: uuid.UUID, assets: list[Asset]) -> dict[uuid.UUID, dict]:
    """state in: verified | pending | expired | unverified (direct proof, or inherited from a verified parent domain)."""
    now = utcnow()
    auths = list(db.scalars(select(AssetAuthorization).where(AssetAuthorization.organization_id == org_id)
                            .order_by(AssetAuthorization.created_at.desc())))
    by_asset: dict[uuid.UUID, list[AssetAuthorization]] = {}
    for a in auths:
        by_asset.setdefault(a.asset_id, []).append(a)

    # Verified parents that opted in to cover their subdomains.
    values = {a.id: a for a in db.scalars(select(Asset).where(Asset.organization_id == org_id,
                                                              Asset.type.in_(["domain", "subdomain"])))}
    parents: list[tuple[str, AssetAuthorization]] = []
    for asset_id, items in by_asset.items():
        parent = values.get(asset_id)
        if parent is None:
            continue
        live = next((x for x in items if _live(x, now) and (x.scope or {}).get("include_subdomains")), None)
        if live:
            parents.append((parent.value, live))

    out: dict[uuid.UUID, dict] = {}
    for asset in assets:
        own = by_asset.get(asset.id, [])
        direct = next((x for x in own if _live(x, now)), None)
        if direct:
            out[asset.id] = _summary("verified", direct, "direct")
            continue
        host = host_of(asset.type, asset.value)
        inherited = None
        if host:
            matches = [(pv, a) for pv, a in parents if host != pv and host.endswith("." + pv) and pv != asset.value]
            if matches:
                inherited = max(matches, key=lambda m: len(m[0]))
        if inherited:
            out[asset.id] = _summary("verified", inherited[1], "inherited", inherited[0])
        elif any(x.status == "pending" and x.revoked_at is None and x.challenge_expires_at
                 and as_utc(x.challenge_expires_at) > now for x in own):
            out[asset.id] = _summary("pending")
        elif any(x.status == "verified" and x.revoked_at is None for x in own):
            out[asset.id] = _summary("expired")
        else:
            out[asset.id] = _summary("unverified")
    return out


def is_scan_authorized(db: Session, asset: Asset) -> dict | None:
    """Return the effective authorization (with scope) if `asset` may be scanned right now, else None."""
    summary = effective_map(db, asset.organization_id, [asset])[asset.id]
    return summary if summary["state"] == "verified" else None
