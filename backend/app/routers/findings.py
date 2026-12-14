from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import SEVERITY_ORDER
from app.deps import OwnedFinding, get_current_user, get_owned_finding, get_owned_scan
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import FindingListOut, FindingOut, FindingStatusIn
from app.services import audit_service

router = APIRouter(tags=["findings"])

_SEVERITY_RANK = {s.value: i for i, s in enumerate(SEVERITY_ORDER)}
SORTS = {"severity", "confidence", "file", "newest"}


@router.get("/scans/{scan_id}/findings", response_model=FindingListOut)
def list_findings(
    severity: str | None = None,
    vuln_type: str | None = None,
    status: str | None = None,
    file: str | None = None,
    detection_source: str | None = None,
    needs_review: bool | None = None,
    sort: str = Query(default="severity"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    scan: Scan = Depends(get_owned_scan),
    db: Session = Depends(get_db),
) -> FindingListOut:
    stmt = select(Finding).where(Finding.scan_id == scan.id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if vuln_type:
        stmt = stmt.where(Finding.vulnerability_type == vuln_type)
    if status:
        stmt = stmt.where(Finding.status == status)
    if file:
        stmt = stmt.where(Finding.file_path == file)
    if detection_source:
        stmt = stmt.where(Finding.detection_source == detection_source)
    if needs_review is not None:
        stmt = stmt.where(Finding.needs_review.is_(needs_review))
    rows = list(db.scalars(stmt))

    if sort == "confidence":
        rows.sort(key=lambda f: (-f.confidence, f.id))
    elif sort == "file":
        rows.sort(key=lambda f: (f.file_path, f.line_start))
    elif sort == "newest":
        rows.sort(key=lambda f: -f.id)
    else:
        rows.sort(key=lambda f: (-_SEVERITY_RANK.get(f.severity, 0), -f.confidence, f.file_path, f.line_start))
    return FindingListOut(items=rows[offset : offset + limit], total=len(rows))

@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(owned: OwnedFinding = Depends(get_owned_finding)) -> Finding:
    return owned.finding

@router.patch("/findings/{finding_id}/status", response_model=FindingOut)
def set_findings_status(
    body: FindingStatusIn,
    request: Request,
    owned: OwnedFinding = Depends(get_owned_finding),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Finding:
    """The developer's triage decision (open / accepted risk / rejected as false positive)."""
    finding = owned.finding
    previous = finding.status
    finding.status = body.status.value
    db.commit()
    audit_service.record(
        db, "finding_status", user_id=user.id, request=request, resource_type="finding", resource_id=finding.id,
        detail={"from": previous, "to": body.status.value},
    )
    return finding