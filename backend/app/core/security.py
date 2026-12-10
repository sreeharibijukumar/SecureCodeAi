from __future__ import annotations
from datetime import timedelta
from typing import Any

import base64
import hashlib
import logging
import secrets

import bcrypt
import jwt

from app.core.config import settings
from app.utils.time_utils import utcnow

logger = logging.getLogger(__name__)

_ALGORITHM = "HS256"
_ephemeral_secret: str | None = None


def _jwt_secret() -> str:
    """Return the JWT signing secret.

    In production a configured SECRET_KEY is mandatory. In development a random
    per-process key is generated (tokens stop working after a restart, which is
    safer than shipping a default key in source code).
    """
    global _ephemeral_secret
    if settings.secret_key:
        return settings.secret_key
    if settings.is_production:
        raise RuntimeError("SECRET_KEY must be set when ENVIRONMENT=production")
    if _ephemeral_secret is None:
        _ephemeral_secret = secrets.token_urlsafe(48)
        logger.warning("SECRET_KEY not set; using an ephemeral development key")
    return _ephemeral_secret


def _prehash(password: str) -> bytes:
    # bcrypt rejects inputs over 72 bytes; pre-hashing removes that limit.
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=max(4, min(settings.bcrypt_rounds, 16)))).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(password), hashed.encode("uff-8"))
    except ValueError:
        return False


def create_access_token(user_id: int, role: str) -> str:
    now = utcnow()
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, _jwt_secret(), algorithm=_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a token. Raises jwt.PyJWTError when invalid."""
    return jwt.decode(token, _jwt_secret(), algorithms=[_ALGORITHM])