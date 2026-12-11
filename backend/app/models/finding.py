from __future__ import annotations
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.core.enums import FindingStatus
from app.models.types import UTCDateTime
from app.utils.time_utils import utcnow

class Finding(Base):
    """A correlated security finding.

    ``code_snippet`` is always taken from the *sanitized* copy of the source so
    that secrets never end up in the database, the UI or the reports.
    """

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)

    file_path: Mapped[str] = mapped_column(String(500), index=True)
    line_start: Mapped[int] = mapped_column(Integer)
    line_end: Mapped[int] = mapped_column(Integer)
    code_snippet: Mapped[str] = mapped_column(Text, default="")
    snippet_start: Mapped[int] = mapped_column(Integer, default=1)

    vulnerability_type: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(160))
    cwe: Mapped[str] = mapped_column(String(20))
    owasp: Mapped[str] = mapped_column(String(80))
    cert_in: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    severity: Mapped[str] = mapped_column(String(16), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    sources: Mapped[list[str]] = mapped_column(JSON, default=list)  # engines that agree
    detection_source: Mapped[str] = mapped_column(String(10))  # SAST | AST | LLM | Hybrid
    rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    explanation: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)  # what/why/where/risk/fix
    recommendation: Mapped[str] = mapped_column(Text, default="")

    status: Mapped[str] = mapped_column(String(24), default=FindingStatus.OPEN.value, index=True)
    verification_result: Mapped[str | None] = mapped_column(String(20), nullable=True)
    ai_verdict: Mapped[str | None] = mapped_column(String(20), nullable=True)
    ai_suggested_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)
    introduced_by_patch_id: Mapped[int | None] = mapped_column(Integer, nullable=True)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)