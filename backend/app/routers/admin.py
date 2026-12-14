from __future__ import annotations
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import PatchStatus
from app.deps import require_admin
from app.models.audit import AuditEvent
from app.models.finding import Finding
from app.models.patch import Patch
from app.models.project import Project
from app.models.scan import Scan
from app.models.user import User
from app.models.verification import Verification
from app.schemas.admin import AdminSettingsIn, AdminSettingsOut, AdminStatsOut, AuditEventOut
from app.schemas.common import MessageOut
from app.services import audit_service, system_settings
from app.services.ai.orchestrator import normalize_order
from app.services.scan_pipeline import cleanup_expired_workspaces

router = APIRouter(prefix="/admin", tags=["admin"])

def _count(db: Session, model) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0

@router.get("/status", response_model=AdminStatsOut)
def stats(_: User = Depends(require_admin), db: Session = Depends(get_db)) -> AdminStatsOut:
    """Aggregates only - no per-user scan content is exposed to administrators."""
    return AdminStatsOut(
        user=_count(db, User),
        active_users=db.scalar(select(func.count()).select_from(User).where(User.is_active.is_(True))) or 0,
        projects=_count(db, Project),
        scans=_count(db, Scan),
        scans_by_status=dict(Counter(db.scalars(select(Scan.status)))),
        findings=_count(db, Finding),
        findings_by_severity=dict(Counter(db.scalars(select(Finding.severity)))),
        patches_applied=db.scalar(select(func.count()).select_from(Patch).where(Patch.status == PatchStatus.APPLIED.value)) or 0,
        verifications_by_result=dict(Counter(db.scalars(select(Verification.result)))),
        workspaces_active=db.scalar(select(func.count()).select_from(Scan).where(Scan.workspace_deleted.is_(False))) or 0,
    )

@router.get("/audit", response_model=list[AuditEventOut])
def audit(
    action: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[AuditEvent]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    return list(db.scalars(stmt))

@router.get("/settings", response_model=AdminSettingsOut)
def get_settings(_: User = Depends(require_admin), db:Session = Depends(get_db)) -> AdminSettingsOut:
    return AdminSettingsOut(**system_settings.all_settings(db))

@router.put("/settings", response_model=AdminSettingsOut)
def update_settings(
    body: AdminSettingsIn, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> AdminSettingsOut:
    changes: dict[str, object] = {}
    if body.ai_allow_cloud is not None:
        system_settings.set_setting(db, system_settings.KEY_AI_ALLOW_CLOUD, body.ai_allow_cloud)
        changes["ai_allow_cloud"] = body.ai_allow_cloud
    if body.ai_provider_order is not None:
        unknown = [p for p in body.ai_provider_order if p not in {"ollama", "groq", "fallback", "rule-based"}]
        if unknown:
            raise HTTPException(422, f"Unknown provider: {unknown[0]}")
        order = normalize_order(body.ai_provider_order)
        system_settings.set_setting(db, system_settings.KEY_AI_PROVIDER_ORDER, order)
        changes["ai_provider_order"] = order
    if changes:
        audit_service.record(db, "settings_changed", user_id=admin.id, request=request, resource_type="settings", detail=changes)
    return AdminSettingsOut(**system_settings.all_settings(db))

@router.post("/cleanup", response_model=MessageOut)
def cleanup(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> MessageOut:
    """Delete expired temporary workspaces now (they are also cleaned up periodically)."""
    removed = cleanup_expired_workspaces(db)
    audit_service.record(db, "workspace_cleanup", user_id=admin.id, request=request, detail={"removed": removed})
    return MessageOut(message=f"Removed {removed} expired workspace(s).")