from __future__ import annotations
from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

class ScanFile(Base):
    """One file that took part in (or was skipped by) a scan (spec: ProjectFile)."""

    __tablename__ = "scan_files"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    path: Mapped[str] = mapped_column(String(500))
    language: Mapped[str | None] = mapped_column(String(20), nullable=True)
    category: Mapped[str] = mapped_column(String(24))  # source | config | sensitive_config
    size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # analyzed | redacted | pending_decision | excluded
    status: Mapped[str] = mapped_column(String(24), default="analyzed")
    redaction_count: Mapped[int] = mapped_column(Integer, default=0)
    redaction_types: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)