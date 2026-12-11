from __future__ import annotations
from typing import NamedTuple

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import Role
from app.core.exceptions import NotFoundError
from app.core.security import decode_access_token
from app.models.chat import ChatSession
from app.models.finding import Finding
from app.models.patch import Patch
from app.models.project import Project
from app.models.scan import Scan
from app.models.user import User

_bearer = HTTPBearer(auto_error=False)

def _unauthorized(detail: str = "Authentication required.") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})

def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer), db: Session = Depends(get_db)) -> User:
    if credentials is None:
        raise _unauthorized()
    try:
        payload = decode_access_token(credentials.credentials)
        user_id = int(payload["sub"])
    except(jwt.PyJWTError, KeyError, ValueError):
        raise _unauthorized("Invalid or expired token.") from None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized("Invalid or expired token.")
    return user

def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != Role.ADMIN.value:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Administrator access required.")
    return user

# ------------------------------------------------------------------ owned resources
def get_owned_project(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user.id:
        raise NotFoundError("Project not found.")
    return project

def get_owned_scan(scan_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.owner_id != user.id:
        raise NotFoundError("Scan not found.")
    return scan


class OwnedFinding(NamedTuple):
    finding: Finding
    scan: Scan


def get_owned_finding(finding_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> OwnedFinding:
    finding = db.get(Finding, finding_id)
    scan = db.get(Scan, finding.scan_id) if finding else None
    if finding is None or scan is None or scan.owner_id != user.id:
        raise NotFoundError("Finding not found.")
    return OwnedFinding(finding, scan)


class OwnedPatch(NamedTuple):
    patch: Patch
    scan: Scan


def get_owned_patch(patch_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> OwnedPatch:
    patch = db.get(Patch, patch_id)
    scan = db.get(Scan, patch.scan_id) if patch else None
    if patch is None or scan is None or scan.owner_id != user.id:
        raise NotFoundError("Patch not found.")
    return OwnedPatch(patch, scan)


class OwnedChat(NamedTuple):
    session: ChatSession
    scan: Scan


def get_owned_chat(session_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> OwnedChat:
    session = db.get(ChatSession, session_id)
    scan = db.get(Scan, session.scan_id) if session else None
    if session is None or scan is None or session.owner_id != user.id or scan.owner_id != user.id:
        raise NotFoundError("Chat session not found.")
    return OwnedChat(session, scan)