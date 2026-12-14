from __future__ import annotations
from collections import Counter
from pathlib import PurePosixPath

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.enums import AIMode, DecisionAction, ScanStatus, SensitiveAction, TERMINAL_SCAN_STATES
from app.core.exceptions import AppError, ConflictError, IngestionError, NotFoundError, PayloadTooLargeError
from app.deps import get_current_user, get_owned_project, get_owned_scan
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.scan_file import ScanFile
from app.models.user import User
from app.schemas.scan import (
    DecisionIn,
    FileContentOut,
    GithubScanIn,
    ScanDetailOut,
    ScanFileOut,
    ScanOptionsIn,
    ScanOut,
    SnippetScanIn,
)
from app.services import audit_service
from app.services.ingestion import intake as intake_service
from app.services.ingestion.types import IntakeResult
from app.services.ingestion.workspace import Workspace
from app.services.scan_pipeline import apply_decision, delete_workspace, prepare_scan, run_analysis
from app.utils.rate_limit import rate_limit_dependency, scan_limiter

router = APIRouter(prefix="/scans", tags=["scans"])
scan_throttle = Depends(rate_limit_dependency(scan_limiter, "scan"))

READABLE_FILE_STATES = {"analyzed", "redacted"}


def _owned_project_for(db: Session, user: User, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user.id:
        raise NotFoundError("Project not found.")
    return project


def _start(
    db: Session,
    request: Request,
    background: BackgroundTasks,
    user: User,
    project: Project,
    intake: IntakeResult,
    options: ScanOptionsIn,
) -> Scan:
    try:
        scan = prepare_scan(db, user=user, project=project, intake=intake, options=options.model_dump(mode="json"))
    except AppError:
        raise
    except Exception:
        raise AppError("The input could not be processed.", status_code=422) from None
    audit_service.record(
        db,
        "scan_created",
        user_id=user.id,
        request=request,
        resource_type="scan",
        resource_id=scan.id,
        detail={"source": scan.source_type, "files": scan.files_total, "cloud_ai": bool(scan.options.get("allow_cloud"))},
    )
    if scan.status != ScanStatus.AWAITING_DECISION.value:
        background.add_task(run_analysis, scan.id)
    return scan


def _read_upload(upload: UploadFile, limit: int) -> bytes:
    data = upload.file.read(limit + 1)
    if len(data) > limit:
        raise PayloadTooLargeError(f"'{upload.filename}' exceeds the upload limit of {settings.max_upload_mb} MB.")
    return data


def _options_from_form(sensitive_action: str, ai_mode: str, allow_cloud: bool, use_semgrep: bool) -> ScanOptionsIn:
    try:
        return ScanOptionsIn(
            sensitive_action=SensitiveAction(sensitive_action),
            ai_mode=AIMode(ai_mode),
            allow_cloud=allow_cloud,
            use_semgrep=use_semgrep,
        )
    except ValueError:
        raise IngestionError("Invalid scan options.") from None


# -------------------------------------------------------------------------- creation
@router.post("/snippet", response_model=ScanOut, status_code=status.HTTP_201_CREATED, dependencies=[scan_throttle])
def scan_snippet(
    body: SnippetScanIn,
    request: Request,
    background: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    project = _owned_project_for(db, user, body.project_id)
    intake = intake_service.from_snippet(body.code, body.language, body.filename)
    return _start(db, request, background, user, project, intake, body.options)


@router.post("/files", response_model=ScanOut, status_code=status.HTTP_201_CREATED, dependencies=[scan_throttle])
def scan_files(
    request: Request,
    background: BackgroundTasks,
    project_id: int = Form(...),
    files: list[UploadFile] = File(...),
    sensitive_action: str = Form("ask"),
    ai_mode: str = Form("auto"),
    allow_cloud: bool = Form(False),
    use_semgrep: bool = Form(True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    project = _owned_project_for(db, user, project_id)
    options = _options_from_form(sensitive_action, ai_mode, allow_cloud, use_semgrep)
    limit = settings.max_upload_mb * 1024 * 1024
    items: list[tuple[str, bytes]] = []
    total = 0
    for upload in files:
        data = _read_upload(upload, limit)
        total += len(data)
        if total > limit:
            raise PayloadTooLargeError(f"The upload exceeds {settings.max_upload_mb} MB in total.")
        items.append((upload.filename or "", data))
    return _start(db, request, background, user, project, intake_service.from_uploads(items), options)


@router.post("/zip", response_model=ScanOut, status_code=status.HTTP_201_CREATED, dependencies=[scan_throttle])
def scan_zip(
    request: Request,
    background: BackgroundTasks,
    project_id: int = Form(...),
    archive: UploadFile = File(...),
    sensitive_action: str = Form("ask"),
    ai_mode: str = Form("auto"),
    allow_cloud: bool = Form(False),
    use_semgrep: bool = Form(True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    project = _owned_project_for(db, user, project_id)
    options = _options_from_form(sensitive_action, ai_mode, allow_cloud, use_semgrep)
    data = _read_upload(archive, settings.max_upload_mb * 1024 * 1024)
    return _start(db, request, background, user, project, intake_service.from_zip(data, archive.filename), options)


@router.post("/github", response_model=ScanOut, status_code=status.HTTP_201_CREATED, dependencies=[scan_throttle])
def scan_github(
    body: GithubScanIn,
    request: Request,
    background: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    """Static-only intake: the repository archive is downloaded and read, never cloned or executed."""
    project = _owned_project_for(db, user, body.project_id)
    return _start(db, request, background, user, project, intake_service.from_github(body.url), body.options)


# ---------------------------------------------------------------------------- reads
@router.get("", response_model=list[ScanOut])
def list_scans(
    project_id: int | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Scan]:
    stmt = select(Scan).where(Scan.owner_id == user.id).order_by(Scan.id.desc()).limit(limit).offset(offset)
    if project_id is not None:
        stmt = stmt.where(Scan.project_id == project_id)
    if status_filter:
        stmt = stmt.where(Scan.status == status_filter.upper())
    return list(db.scalars(stmt))


@router.get("/{scan_id}", response_model=ScanDetailOut)
def get_scan(scan: Scan = Depends(get_owned_scan), db: Session = Depends(get_db)) -> ScanDetailOut:
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    detail = ScanDetailOut.model_validate(scan)
    detail.privacy_summary = scan.privacy_summary or {}
    detail.notes = scan.notes or []
    detail.by_severity = dict(Counter(f.severity for f in findings))
    detail.by_type = dict(Counter(f.vulnerability_type for f in findings))
    detail.by_status = dict(Counter(f.status for f in findings))
    return detail


@router.post("/{scan_id}/decision", response_model=ScanOut)
def decide(
    body: DecisionIn,
    request: Request,
    background: BackgroundTasks,
    scan: Scan = Depends(get_owned_scan),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    """Answer the 'sensitive configuration detected' prompt (Exclude / Redact / Cancel)."""
    should_run = apply_decision(db, scan, DecisionAction(body.action))
    audit_service.record(
        db, "scan_decision", user_id=user.id, request=request, resource_type="scan", resource_id=scan.id,
        detail={"action": body.action.value},
    )
    if should_run:
        background.add_task(run_analysis, scan.id)
    return scan


@router.get("/{scan_id}/files", response_model=list[ScanFileOut])
def list_files(scan: Scan = Depends(get_owned_scan), db: Session = Depends(get_db)) -> list[ScanFile]:
    return list(db.scalars(select(ScanFile).where(ScanFile.scan_id == scan.id).order_by(ScanFile.path)))


def _scan_file(db: Session, scan: Scan, path: str) -> ScanFile:
    scan_file = db.scalar(select(ScanFile).where(ScanFile.scan_id == scan.id, ScanFile.path == path))
    if scan_file is None or scan_file.status not in READABLE_FILE_STATES:
        raise NotFoundError("File not found.")
    return scan_file


@router.get("/{scan_id}/files/sanitized", response_model=FileContentOut)
def sanitized_file(
    path: str = Query(min_length=1, max_length=500), scan: Scan = Depends(get_owned_scan), db: Session = Depends(get_db)
) -> FileContentOut:
    """The redacted copy of a file - exactly what the AI is allowed to see."""
    scan_file = _scan_file(db, scan, path)
    workspace = Workspace(scan.id)
    if scan.workspace_deleted or not workspace.has_sanitized(path):
        raise ConflictError("The temporary workspace for this scan was deleted.")
    return FileContentOut(path=path, language=scan_file.language, content=workspace.read_sanitized(path))


@router.get("/{scan_id}/files/current", response_class=PlainTextResponse)
def download_current_file(
    path: str = Query(min_length=1, max_length=500), scan: Scan = Depends(get_owned_scan), db: Session = Depends(get_db)
) -> PlainTextResponse:
    """The (possibly patched) source file, returned only to its owner and never sent to any AI."""
    scan_file = _scan_file(db, scan, path)
    workspace = Workspace(scan.id)
    if scan_file.category != "source" or scan.workspace_deleted or not workspace.has_original(path):
        raise ConflictError("The source file is no longer available.")
    filename = PurePosixPath(path).name.replace('"', "")
    return PlainTextResponse(
        workspace.read_original(path),
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )


# -------------------------------------------------------------------------- deletion
@router.delete("/{scan_id}/workspace", response_model=ScanOut)
def purge_workspace(
    request: Request,
    scan: Scan = Depends(get_owned_scan),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    """Delete the temporary source copies now (findings and the report are kept)."""
    if ScanStatus(scan.status) not in TERMINAL_SCAN_STATES:
        raise ConflictError("The scan is still running.")
    delete_workspace(db, scan)
    audit_service.record(db, "workspace_deleted", user_id=user.id, request=request, resource_type="scan", resource_id=scan.id)
    return scan


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    request: Request,
    scan: Scan = Depends(get_owned_scan),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    running = ScanStatus(scan.status) not in TERMINAL_SCAN_STATES and scan.status != ScanStatus.AWAITING_DECISION.value
    if running:
        raise ConflictError("The scan is still running.")
    scan_id = scan.id
    delete_workspace(db, scan)
    db.delete(scan)
    db.commit()
    audit_service.record(db, "scan_deleted", user_id=user.id, request=request, resource_type="scan", resource_id=scan_id)