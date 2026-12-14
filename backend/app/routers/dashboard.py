from __future__ import annotations
from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import FindingStatus
from app.deps import get_current_user
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.admin import DashboardOut

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

@router.get("", response_model=DashboardOut)
def dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> DashboardOut:
    """The signed-in user's own numbers (never other users')."""
    scans = list(db.scalars(select(Scan).where(Scan.owner_id == user.id).order_by(Scan.id.desc())))
    scan_ids = [s.id for s in scans]
    findings = list(db.scalars(select(Finding).where(Finding.scan_id.in_(scan_ids)))) if scan_ids else []
    return DashboardOut(
        scans_total=len(scans),
        findings_total=len(findings),
        open_findings=sum(1 for f in findings if f.status in (FindingStatus.OPEN.value, FindingStatus.VERIFICATION_FAILED.value)),
        fixed_findings=sum(1 for f in findings if f.status == FindingStatus.FIXED.value),
        redactions_total=sum(s.redactions_total for s in scans),
        by_severity=dict(Counter(f.severity for f in findings)),
        by_type=dict(Counter(f.vulnerability_type for f in findings)),
        by_status=dict(Counter(f.status for f in findings)),
        recent_scans=[
            {
                "id": s.id,
                "source_ref": s.source_ref,
                "source_type": s.source_type,
                "status": s.status,
                "findings_total": s.findings_total,
                "created_at": s.created_at.isoformat(),
            }
            for s in scans[:6]
        ],
    )