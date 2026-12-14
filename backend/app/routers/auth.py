from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import Role
from app.core.exceptions import AppError
from app.core.security import create_access_token, hash_password, verify_password
from app.deps import get_current_user
from app.models.user import User
from app.schemas.user import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.services import audit_service
from app.utils.hashing import short_hash
from app.utils.rate_limit import login_limiter, rate_limit_dependency, register_limiter

router = APIRouter(prefix="/auth", tags=["auth"])

_dummy_hash: str | None = None

def _burn_password_check(password: str) -> None:
    """Spend the same time whether or not the account exists (blunts user enumeration by timing)."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("not-a-real-password-1")
    verify_password(password, _dummy_hash)

@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(register_limiter, "register"))],
)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    email, username = body.email.lower(), body.username.strip()
    existing = db.scalar(select(User).where(or_(User.email == email, User.username == username)))
    if existing is not None:
        raise AppError("That email or username is already in use.", status_code=409)
    user = User(email=email, username=username, hash_password=hash_password(body.password), role=Role.DEVELOPER.value)
    db.add(user)
    db.commit()
    audit_service.record(db, "register", user_id=user.id, request=request, resource_type="user", resource_id=user.id)
    return TokenResponse(access_token=create_access_token(user.id, user.role), user=UserOut.model_validate(user))

@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(register_limiter, "register"))],
)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    email, username = body.email.lower(), body.username.strip()
    existing = db.scalar(select(User).where(or_(User.email == email, User.username == username)))
    if existing is not None:
        raise AppError("That email or username is already in use.", status_code=409)
    user = User(email=email, username=username, hash_password=hash_password(body.password), role=Role.DEVELOPER.value)
    db.add(user)
    db.commit()
    audit_service.record(db, "register", user_id=user.id, request=request, resource_type="user", resource_id=user.id)
    return TokenResponse(access_token=create_access_token(user.id, user.role), user=UserOut.model_validate(user))

@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_dependency(login_limiter, "login"))],
)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    identifier = body.identifier.strip().lower()
    user = db.scalar(select(User).where(or_(User.email == identifier, User.username == body.identifier.strip())))
    if user is None:
        _burn_password_check(body.password)
    if user is None or not user.is_active or not verify_password(body.password, user.hashed_password):
        audit_service.record(
            db, "login_failed", request=request, detail={"identifier": short_hash(identifier)}
        )
        raise AppError("Incorrect email/username or password.", status_code=401)
    audit_service.record(db, "login", user_id=user.id, request=request, resource_type="user", resource_id=user.id)
    return TokenResponse(access_token=create_access_token(user.id, user.role), user=UserOut.model_validate(user))

@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user