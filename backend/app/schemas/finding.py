from __future__ import annotations
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from app.core.enums import FindingStatus

USER_SETTABLE_STATUSES = {FindingStatus.OPEN, FindingStatus.ACCEPTED, FindingStatus.REJECTED}


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str
    snippet_start: int
    vulnerability_type: str
    title: str
    cwe: str
    owasp: str
    cert_in: dict[str, Any] | None
    severity: str
    confidence: float
    sources: list[str]
    detection_source: str
    rule_ids: list[str]
    evidence: list[dict[str, Any]]
    explanation: dict[str, str]
    recommendation: str
    status: str
    verification_result: str | None
    ai_verdict: str | None
    ai_suggested_severity: str | None
    needs_review: bool
    introduced_by_patch_id: int | None
    created_at: datetime
    updated_at: datetime


class FindingListOut(BaseModel):
    items: list[FindingOut]
    total: int


class FindingStatusIn(BaseModel):
    status: FindingStatus

    @field_validator("status")
    @classmethod
    def _allowed(cls, value: FindingStatus) -> FindingStatus:
        if value not in USER_SETTABLE_STATUSES:
            raise ValueError("Status can be set to Open, Accepted or Rejected. Fixed is decided by verification.")
        return value


class ExplanationOut(BaseModel):
    explanation: dict[str, str]
    provider: str
    is_llm: bool
    notes: list[str] = []