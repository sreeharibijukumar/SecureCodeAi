"""Audit trail for security-relevant events. Details must never contain raw secrets."""
from __future__ import annotations
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.models.audit import AuditEvent
from app.services.ingestion.redactor import redact_object

def record(
        db: Session,
        action: str,
        *,
        user_id: int | None = None,
        request: Request | None = None,
        resource_type: str | None = None,
        resource_id: int | str | None = None,
        detail: dict[str, Any] | None = None,
        commit: bool = True,
) -> None:
    safe_detail, _ = redact_object(detail or {})  # belt and braces: details are IDs/counts only
    db.add(
        AuditEvent(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            ip_address=(request.client.host if request and request.client else None),
            detail=safe_detail,
        )
    )
    if commit:
        db.commit()