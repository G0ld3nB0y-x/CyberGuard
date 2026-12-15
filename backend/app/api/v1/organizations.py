import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, as_utc, can_assign, get_current_user, require_role
from app.core.config import get_settings
from app.core.security import hash_token, new_opaque_token
from app.db.base import utcnow
from app.db.session import get_db
from app.models import AuditLog, Invitation, Membership, Organization, User
from app.models.enums import Role
from app.schemas.common import (
    AuditOut,
    InvitationOut,
    InviteIn,
    MemberOut,
    Message,
    OrgCreate,
    OrgOut,
    OrgUpdate,
    RoleUpdate,
    TokenIn,
)
from app.services.audit import audit
from app.services.email import send_email
from app.services.orgs import count_owners, unique_slug

router = APIRouter(tags=["organizations"])


def _org_out(org: Organization, role: str) -> OrgOut:
    out = OrgOut.model_validate(org)
    out.role = Role(role)
    return out


@router.get("/organizations", response_model=list[OrgOut])
def list_organizations(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Organization, Membership.role)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(Membership.user_id == user.id).order_by(Organization.name)
    ).all()
    return [_org_out(o, r) for o, r in rows]


@router.post("/organizations", response_model=OrgOut, status_code=201)
def create_organization(
    body: OrgCreate, request: Request,
    user: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    org = Organization(
        name=body.name.strip(), slug=unique_slug(db, body.name), timezone=body.timezone,
        default_locale=body.default_locale, currency=body.currency, created_by=user.id,
    )
    db.add(org)
    db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role=Role.OWNER.value))
    audit(db, "organization.created", request=request, actor_id=user.id, org_id=org.id,
          target_type="organization", target_id=org.id)
    db.commit()
    return _org_out(org, Role.OWNER.value)


@router.get("/organizations/{org_id}", response_model=OrgOut)
def get_organization(ctx: OrgContext = Depends(require_role(Role.VIEWER))):
    return _org_out(ctx.org, ctx.membership.role)


@router.patch("/organizations/{org_id}", response_model=OrgOut)
def update_organization(
    body: OrgUpdate, request: Request,
    ctx: OrgContext = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db),
):
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    for k, v in changes.items():
        setattr(ctx.org, k, v.strip() if isinstance(v, str) else v)
    audit(db, "organization.updated", request=request, actor_id=ctx.user.id, org_id=ctx.org.id,
          target_type="organization", target_id=ctx.org.id, details={"fields": list(changes)})
    db.commit()
    return _org_out(ctx.org, ctx.membership.role)


@router.get("/organizations/{org_id}/members", response_model=list[MemberOut])
def list_members(ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Membership, User).join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == ctx.org.id).order_by(User.full_name)
    ).all()
    return [MemberOut(user_id=u.id, email=u.email, full_name=u.full_name, role=Role(m.role),
                      joined_at=m.created_at) for m, u in rows]


@router.post("/organizations/{org_id}/members", response_model=InvitationOut, status_code=201)
def invite_member(
    body: InviteIn, request: Request,
    ctx: OrgContext = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db),
):
    if not can_assign(ctx.role, body.role):
        raise HTTPException(403, "Vous ne pouvez pas attribuer ce rôle")
    email = body.email.lower()
    existing = db.scalar(select(Membership.id).join(User, User.id == Membership.user_id).where(
        Membership.organization_id == ctx.org.id, User.email == email))
    if existing:
        raise HTTPException(409, "Cet utilisateur est déjà membre")
    for old in db.scalars(select(Invitation).where(
            Invitation.organization_id == ctx.org.id, Invitation.email == email,
            Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None))):
        old.revoked_at = utcnow()
    s = get_settings()
    raw, digest = new_opaque_token()
    inv = Invitation(organization_id=ctx.org.id, email=email, role=body.role.value, token_hash=digest,
                     invited_by=ctx.user.id, expires_at=utcnow() + timedelta(days=s.invitation_days))
    db.add(inv)
    db.flush()
    audit(db, "member.invited", request=request, actor_id=ctx.user.id, org_id=ctx.org.id,
          target_type="invitation", target_id=inv.id, details={"email": email, "role": body.role.value})
    db.commit()
    send_email(email, f"CyberGuard — Invitation à rejoindre {ctx.org.name}",
               f"{ctx.user.full_name} vous invite à rejoindre « {ctx.org.name} » "
               f"({body.role.value}).\n\nAccepter : {s.frontend_url}/invitations/accept?token={raw}\n")
    return inv


@router.get("/organizations/{org_id}/invitations", response_model=list[InvitationOut])
def list_invitations(ctx: OrgContext = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db)):
    return db.scalars(select(Invitation).where(
        Invitation.organization_id == ctx.org.id, Invitation.accepted_at.is_(None),
        Invitation.revoked_at.is_(None)).order_by(Invitation.created_at.desc())).all()


@router.patch("/organizations/{org_id}/members/{user_id}", response_model=MemberOut)
def change_member_role(
    user_id: uuid.UUID, body: RoleUpdate, request: Request,
    ctx: OrgContext = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db),
):
    m = db.scalar(select(Membership).where(
        Membership.organization_id == ctx.org.id, Membership.user_id == user_id))
    if m is None:
        raise HTTPException(404, "Membre introuvable")
    if not (can_assign(ctx.role, Role(m.role)) and can_assign(ctx.role, body.role)):
        raise HTTPException(403, "Permissions insuffisantes pour ce changement de rôle")
    if m.role == Role.OWNER.value and body.role != Role.OWNER and count_owners(db, ctx.org.id) <= 1:
        raise HTTPException(409, "L'organisation doit conserver au moins un propriétaire")
    previous, m.role = m.role, body.role.value
    audit(db, "member.role_changed", request=request, actor_id=ctx.user.id, org_id=ctx.org.id,
          target_type="user", target_id=user_id, details={"from": previous, "to": body.role.value})
    db.commit()
    u = db.get(User, user_id)
    return MemberOut(user_id=u.id, email=u.email, full_name=u.full_name, role=body.role,
                     joined_at=m.created_at)


@router.delete("/organizations/{org_id}/members/{user_id}", status_code=204)
def remove_member(
    user_id: uuid.UUID, request: Request,
    ctx: OrgContext = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db),
):
    m = db.scalar(select(Membership).where(
        Membership.organization_id == ctx.org.id, Membership.user_id == user_id))
    if m is None:
        raise HTTPException(404, "Membre introuvable")
    is_self = user_id == ctx.user.id
    if not is_self:
        if ctx.role not in (Role.ADMIN, Role.OWNER):
            raise HTTPException(403, "Permissions insuffisantes")
        if not can_assign(ctx.role, Role(m.role)):
            raise HTTPException(403, "Permissions insuffisantes pour retirer ce membre")
    if m.role == Role.OWNER.value and count_owners(db, ctx.org.id) <= 1:
        raise HTTPException(409, "L'organisation doit conserver au moins un propriétaire")
    db.delete(m)
    audit(db, "member.left" if is_self else "member.removed", request=request, actor_id=ctx.user.id,
          org_id=ctx.org.id, target_type="user", target_id=user_id)
    db.commit()


@router.get("/organizations/{org_id}/audit-logs", response_model=list[AuditOut])
def audit_logs(
    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
    ctx: OrgContext = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db),
):
    return db.scalars(select(AuditLog).where(AuditLog.organization_id == ctx.org.id)
                      .order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)).all()


@router.post("/invitations/accept", response_model=OrgOut)
def accept_invitation(
    body: TokenIn, request: Request,
    user: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    inv = db.scalar(select(Invitation).where(Invitation.token_hash == hash_token(body.token)))
    bad = HTTPException(400, "Invitation invalide ou expirée")
    if inv is None or inv.accepted_at or inv.revoked_at or as_utc(inv.expires_at) < utcnow():
        raise bad
    if inv.email != user.email:
        raise bad  # invitation is bound to the invited address
    if user.email_verified_at is None and get_settings().require_email_verification:
        raise HTTPException(403, "Vérifiez votre e-mail avant d'accepter une invitation")
    if db.scalar(select(Membership.id).where(
            Membership.organization_id == inv.organization_id, Membership.user_id == user.id)) is None:
        db.add(Membership(user_id=user.id, organization_id=inv.organization_id, role=inv.role))
    inv.accepted_at = utcnow()
    audit(db, "member.joined", request=request, actor_id=user.id, org_id=inv.organization_id,
          target_type="user", target_id=user.id, details={"role": inv.role})
    db.commit()
    return _org_out(db.get(Organization, inv.organization_id), inv.role)


__all__ = ["router", "Message"]
