from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.deps import get_current_user, get_owned_project
from app.models.project import Project
from app.models.scan import Scan
from app.models.user import User
from app.schemas.project import ProjectCreate, ProjectOut, ProjectUpdate
from app.services import audit_service
from app.services.scan_pipeline import delete_workspace

router = APIRouter(prefix="/projects", tags=["projects"])


def _out(db: Session, project: Project) -> ProjectOut:
    count = db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id == project.id)) or 0
    return ProjectOut(
        id=project.id, name=project.name, description=project.description, created_at=project.created_at, scan_count=count
    )


@router.get("", response_model=list[ProjectOut])
def list_projects(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> list[ProjectOut]:
    projects = db.scalars(select(Project).where(Project.owner_id == user.id).order_by(Project.id.desc()))
    return [_out(db, p) for p in projects]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    body: ProjectCreate, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> ProjectOut:
    project = Project(owner_id=user.id, name=body.name.strip(), description=body.description)
    db.add(project)
    db.commit()
    audit_service.record(db, "project_created", user_id=user.id, request=request, resource_type="project", resource_id=project.id)
    return _out(db, project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project: Project = Depends(get_owned_project), db: Session = Depends(get_db)) -> ProjectOut:
    return _out(db, project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    body: ProjectUpdate, project: Project = Depends(get_owned_project), db: Session = Depends(get_db)
) -> ProjectOut:
    if body.name is not None:
        project.name = body.name.strip()
    if body.description is not None:
        project.description = body.description
    db.commit()
    return _out(db, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    request: Request,
    project: Project = Depends(get_owned_project),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    for scan in db.scalars(select(Scan).where(Scan.project_id == project.id)):
        if not scan.workspace_deleted:
            delete_workspace(db, scan)
    project_id = project.id
    db.delete(project)
    db.commit()
    audit_service.record(db, "project_deleted", user_id=user.id, request=request, resource_type="project", resource_id=project_id)