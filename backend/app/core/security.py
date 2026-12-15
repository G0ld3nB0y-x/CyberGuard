import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

# argon2-cffi's default PasswordHasher is Argon2id.
_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing-equalisation")
JWT_ALG = "HS256"


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Always performs one Argon2 verification, even for unknown users (timing)."""
    try:
        ok = _hasher.verify(password_hash or _DUMMY_HASH, password)
        return ok and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_opaque_token() -> tuple[str, str]:
    """Return (raw_token, sha256_hex). Only the hash is ever stored."""
    raw = secrets.token_urlsafe(48)
    return raw, hash_token(raw)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def create_access_token(user_id: uuid.UUID) -> tuple[str, int]:
    s = get_settings()
    now = datetime.now(UTC)
    exp = now + timedelta(minutes=s.access_token_minutes)
    payload = {"sub": str(user_id), "iat": now, "exp": exp, "typ": "access", "jti": uuid.uuid4().hex}
    return jwt.encode(payload, s.secret_key, algorithm=JWT_ALG), s.access_token_minutes * 60


def decode_access_token(token: str) -> uuid.UUID | None:
    try:
        data = jwt.decode(
            token, get_settings().secret_key, algorithms=[JWT_ALG],
            options={"require": ["exp", "sub", "typ"]},
        )
        if data.get("typ") != "access":
            return None
        return uuid.UUID(data["sub"])
    except (jwt.PyJWTError, ValueError):
        return None


def validate_password_strength(password: str) -> str | None:
    if len(password) < 12:
        return "Le mot de passe doit contenir au moins 12 caractères."
    if len(password) > 128:
        return "Le mot de passe est trop long (128 max)."
    if password.lower() == password or password.upper() == password:
        return "Le mot de passe doit mélanger majuscules et minuscules."
    if not any(c.isdigit() for c in password):
        return "Le mot de passe doit contenir au moins un chiffre."
    return None
