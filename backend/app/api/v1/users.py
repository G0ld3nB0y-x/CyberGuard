from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.security import hash_password, validate_password_strength, verify_password
from app.db.base import utcnow
from app.db.session import get_db
from app.models import RefreshToken, User
from app.schemas.common import ChangePasswordIn, Message, UserOut, UserUpdate
from app.services.audit import audit
from app.services.users import to_user_out

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return to_user_out(user)


@router.patch("/me", response_model=UserOut)
def update_me(body: UserUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if body.full_name is not None:
        user.full_name = body.full_name.strip()
    if body.locale is not None:
        user.locale = body.locale
    db.commit()
    return to_user_out(user)


@router.post("/me/change-password", response_model=Message)
def change_password(
    body: ChangePasswordIn, request: Request,
    user: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Mot de passe actuel incorrect")
    if (err := validate_password_strength(body.new_password)):
        raise HTTPException(422, err)
    user.password_hash = hash_password(body.new_password)
    db.execute(update(RefreshToken).where(
        RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None)).values(revoked_at=utcnow()))
    audit(db, "user.password_changed", request=request, actor_id=user.id)
    db.commit()
    return Message(message="Mot de passe modifié. Les autres sessions ont été déconnectées.")
