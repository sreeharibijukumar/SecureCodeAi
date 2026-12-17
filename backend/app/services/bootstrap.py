"""First-run setup: create the administrator account from environment variables."""
from __future__ import annotations

import logging

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import Role
from app.core.security import hash_password
from app.models.user import User

logger = logging.getLogger(__name__)

MIN_ADMIN_PASSWORD_LENGTH = 12


def bootstrap_admin(db: Session) -> None:
    """Create the admin from ADMIN_EMAIL / ADMIN_PASSWORD once. Never overwrites an existing account."""
    email, password = settings.admin_email.strip().lower(), settings.admin_password
    if not email or not password:
        return
    if len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        logger.error("ADMIN_PASSWORD is shorter than %d characters; admin account not created.", MIN_ADMIN_PASSWORD_LENGTH)
        return
    username = settings.admin_username.strip() or "admin"
    existing = db.scalar(select(User).where(or_(User.email == email, User.username == username)))
    if existing is not None:
        return
    db.add(User(email=email, username=username, hashed_password=hash_password(password), role=Role.ADMIN.value))
    db.commit()
    logger.info("Created the administrator account '%s'.", username)