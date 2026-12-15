from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.deps import as_utc
from app.core.config import get_settings
from app.core.rate_limit import RateLimit
from app.core.security import (
    create_access_token,
    hash_password,
    hash_token,
    new_opaque_token,
    validate_password_strength,
    verify_password,
)
from app.db.base import utcnow
from app.db.session import get_db
from app.models import EmailToken, Membership, Organization, RefreshToken, User
from app.models.enums import EmailTokenPurpose, Role
from app.schemas.common import (
    EmailIn,
    LoginIn,
    Message,
    RegisterIn,
    ResetPasswordIn,
    TokenIn,
    TokenOut,
    UserOut,
)
from app.services.audit import audit
from app.services.email import send_email
from app.services.orgs import unique_slug
from app.services.users import to_user_out

router = APIRouter(prefix="/auth", tags=["auth"])
COOKIE = "cg_refresh"
COOKIE_PATH = "/api/v1/auth"
GENERIC_OK = Message(message="Si les informations sont valides, un e-mail vous a été envoyé.")


def _set_refresh_cookie(response: Response, raw: str) -> None:
    s = get_settings()
    response.set_cookie(
        COOKIE, raw, max_age=s.refresh_token_days * 86400, httponly=True, secure=s.cookie_secure,
        samesite="strict", path=COOKIE_PATH,
    )


def _issue_session(db: Session, user: User, request: Request, response: Response) -> TokenOut:
    s = get_settings()
    raw, digest = new_opaque_token()
    now = utcnow()
    db.add(RefreshToken(
        user_id=user.id, token_hash=digest, created_at=now,
        expires_at=now + timedelta(days=s.refresh_token_days),
        user_agent=(request.headers.get("user-agent") or "")[:300],
        ip_address=request.client.host if request.client else None,
    ))
    access, ttl = create_access_token(user.id)
    _set_refresh_cookie(response, raw)
    return TokenOut(access_token=access, expires_in=ttl, user=to_user_out(user))


def _send_email_token(db: Session, user: User, purpose: EmailTokenPurpose) -> None:
    s = get_settings()
    raw, digest = new_opaque_token()
    now = utcnow()
    hours = s.email_token_hours if purpose == EmailTokenPurpose.VERIFY_EMAIL else s.reset_token_minutes / 60
    db.add(EmailToken(
        user_id=user.id, purpose=purpose.value, token_hash=digest, created_at=now,
        expires_at=now + timedelta(hours=hours),
    ))
    if purpose == EmailTokenPurpose.VERIFY_EMAIL:
        link = f"{s.frontend_url}/verify-email?token={raw}"
        send_email(user.email, "CyberGuard — Confirmez votre adresse e-mail",
                   f"Bonjour {user.full_name},\n\nConfirmez votre e-mail : {link}\n")
    else:
        link = f"{s.frontend_url}/reset-password?token={raw}"
        send_email(user.email, "CyberGuard — Réinitialisation du mot de passe",
                   f"Pour choisir un nouveau mot de passe : {link}\n\nSi vous n'êtes pas à l'origine "
                   "de cette demande, ignorez ce message.\n")


def _consume_email_token(db: Session, raw: str, purpose: EmailTokenPurpose) -> User:
    tok = db.scalar(select(EmailToken).where(
        EmailToken.token_hash == hash_token(raw), EmailToken.purpose == purpose.value))
    if tok is None or tok.used_at is not None or as_utc(tok.expires_at) < utcnow():
        raise HTTPException(400, "Lien invalide ou expiré")
    tok.used_at = utcnow()
    user = db.get(User, tok.user_id)
    if user is None:
        raise HTTPException(400, "Lien invalide ou expiré")
    return user


@router.post("/register", status_code=202, response_model=Message,
             dependencies=[Depends(RateLimit("register", 10, 3600))])
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    if (err := validate_password_strength(body.password)):
        raise HTTPException(422, err)
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)) is None:
        user = User(email=email, password_hash=hash_password(body.password),
                    full_name=body.full_name.strip())
        db.add(user)
        db.flush()
        if body.organization_name:
            org = Organization(name=body.organization_name.strip(),
                               slug=unique_slug(db, body.organization_name), created_by=user.id)
            db.add(org)
            db.flush()
            db.add(Membership(user_id=user.id, organization_id=org.id, role=Role.OWNER.value))
            audit(db, "organization.created", request=request, actor_id=user.id, org_id=org.id,
                  target_type="organization", target_id=org.id)
        audit(db, "user.registered", request=request, actor_id=user.id)
        _send_email_token(db, user, EmailTokenPurpose.VERIFY_EMAIL)
        db.commit()
    # Same response whether or not the address already exists (no account enumeration).
    return Message(message="Compte créé. Vérifiez votre boîte e-mail pour confirmer votre adresse.")


@router.post("/login", response_model=TokenOut, dependencies=[Depends(RateLimit("login", 10, 60))])
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    invalid = HTTPException(401, "Identifiants invalides")
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    ok = verify_password(body.password, user.password_hash if user else None)
    now = utcnow()
    if user is not None and user.locked_until and as_utc(user.locked_until) > now:
        raise invalid  # locked: indistinguishable from a bad password
    if not ok or user is None:
        if user is not None:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= s.max_failed_logins:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_login_attempts = 0
                audit(db, "auth.account_locked", request=request, actor_id=user.id)
            audit(db, "auth.login_failed", request=request, actor_id=user.id)
            db.commit()
        raise invalid
    if not user.is_active:
        raise invalid
    if s.require_email_verification and user.email_verified_at is None:
        raise HTTPException(403, "E-mail non vérifié. Consultez votre boîte de réception.")
    user.failed_login_attempts, user.locked_until, user.last_login_at = 0, None, now
    result = _issue_session(db, user, request, response)
    audit(db, "auth.login", request=request, actor_id=user.id)
    db.commit()
    return result


@router.post("/refresh", response_model=TokenOut, dependencies=[Depends(RateLimit("refresh", 60, 60))])
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(COOKIE)
    unauthorized = HTTPException(401, "Session expirée")
    if not raw:
        raise unauthorized
    tok = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)))
    if tok is None:
        raise unauthorized
    now = utcnow()
    if tok.revoked_at is not None:
        # Reuse of a rotated token => likely theft: kill every session of this user.
        db.execute(update(RefreshToken).where(
            RefreshToken.user_id == tok.user_id, RefreshToken.revoked_at.is_(None)
        ).values(revoked_at=now))
        audit(db, "auth.refresh_reuse_detected", request=request, actor_id=tok.user_id)
        db.commit()
        raise unauthorized
    user = db.get(User, tok.user_id)
    if as_utc(tok.expires_at) < now or user is None or not user.is_active:
        raise unauthorized
    tok.revoked_at = now
    result = _issue_session(db, user, request, response)
    db.commit()
    return result


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(COOKIE)
    if raw:
        tok = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)))
        if tok and tok.revoked_at is None:
            tok.revoked_at = utcnow()
            audit(db, "auth.logout", request=request, actor_id=tok.user_id)
            db.commit()
    response.delete_cookie(COOKIE, path=COOKIE_PATH)
    response.status_code = 204
    return response


@router.post("/verify-email", response_model=Message)
def verify_email(body: TokenIn, request: Request, db: Session = Depends(get_db)):
    user = _consume_email_token(db, body.token, EmailTokenPurpose.VERIFY_EMAIL)
    user.email_verified_at = utcnow()
    audit(db, "user.email_verified", request=request, actor_id=user.id)
    db.commit()
    return Message(message="Adresse e-mail confirmée.")


@router.post("/forgot-password", status_code=202, response_model=Message,
             dependencies=[Depends(RateLimit("forgot", 5, 3600))])
def forgot_password(body: EmailIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if user and user.is_active:
        _send_email_token(db, user, EmailTokenPurpose.PASSWORD_RESET)
        db.commit()
    return GENERIC_OK


@router.post("/reset-password", response_model=Message,
             dependencies=[Depends(RateLimit("reset", 10, 3600))])
def reset_password(body: ResetPasswordIn, request: Request, db: Session = Depends(get_db)):
    if (err := validate_password_strength(body.new_password)):
        raise HTTPException(422, err)
    user = _consume_email_token(db, body.token, EmailTokenPurpose.PASSWORD_RESET)
    user.password_hash = hash_password(body.new_password)
    user.failed_login_attempts, user.locked_until = 0, None
    db.execute(update(RefreshToken).where(
        RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None)).values(revoked_at=utcnow()))
    audit(db, "auth.password_reset", request=request, actor_id=user.id)
    db.commit()
    return Message(message="Mot de passe mis à jour. Reconnectez-vous.")


__all__ = ["router", "UserOut"]
