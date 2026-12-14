from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import Role
from app.core.exceptions import AppError, NotFoundError
from app.core.security import hash_password, verify_password
from app.deps import get_current_user, require_admin
from app.models.user import User
from app.schemas.common import MessageOut
from app.schemas.user import PasswordChange, UserAdminUpdate, UserOut
from app.services import audit_service

router = APIRouter(prefix="/users", tags=["users"])


@router.post("/me/password", response_model=MessageOut)
def change_password(
    body: PasswordChange, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MessageOut:
    if not verify_password(body.current_password, user.hashed_password):
        raise AppError("The current password is incorrect.", status_code=400)
    user.hashed_password = hash_password(body.new_password)
    db.commit()
    audit_service.record(db, "password_changed", user_id=user.id, request=request, resource_type="user", resource_id=user.id)
    return MessageOut(message="Password updated.")


@router.get("", response_model=list[UserOut])
def list_users(_: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[User]:
    return list(db.scalars(select(User).order_by(User.id)))


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    body: UserAdminUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found.")
    if target.id == admin.id and (body.is_active is False or (body.role is not None and body.role != Role.ADMIN)):
        raise AppError("You cannot demote or deactivate your own account.", status_code=409)
    changes: dict[str, object] = {}
    if body.role is not None and body.role.value != target.role:
        target.role = body.role.value
        changes["role"] = body.role.value
    if body.is_active is not None and body.is_active != target.is_active:
        target.is_active = body.is_active
        changes["is_active"] = body.is_active
    db.commit()
    if changes:
        audit_service.record(
            db, "user_updated", user_id=admin.id, request=request, resource_type="user", resource_id=target.id, detail=changes
        )
    return target