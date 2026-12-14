from __future__ import annotations
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import settings
from app.core.enums import AIMode, DecisionAction, SensitiveAction


class ScanOptionsIn(BaseModel):
    sensitive_action: SensitiveAction = SensitiveAction.ASK
    ai_mode: AIMode = AIMode.AUTO
    allow_cloud: bool = Field(default=False, description="Explicit opt-in to send sanitized code to a cloud AI provider")
    use_semgrep: bool = True


class SnippetScanIn(BaseModel):
    project_id: int
    code: str = Field(min_length=1, max_length=settings.max_file_kb * 1024)
    language: str = Field(pattern=r"^(python|java|javascript)$")
    filename: str | None = Field(default=None, max_length=200)
    options: ScanOptionsIn = Field(default_factory=ScanOptionsIn)


class GithubScanIn(BaseModel):
    project_id: int
    url: str = Field(min_length=10, max_length=300)
    options: ScanOptionsIn = Field(default_factory=ScanOptionsIn)


class DecisionIn(BaseModel):
    action: DecisionAction


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    source_type: str
    source_ref: str | None
    status: str
    progress: int
    stage_message: str | None
    error: str | None
    options: dict[str, Any]
    languages: dict[str, int]
    engines_used: list[str]
    ai_provider: str | None
    ai_is_llm: bool
    ai_status: str | None
    files_total: int
    files_analyzed: int
    files_excluded: int
    findings_total: int
    redactions_total: int
    workspace_deleted: bool
    duration_ms: int | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    expires_at: datetime | None


class ScanDetailOut(ScanOut):
    privacy_summary: dict[str, Any]
    notes: list[str]
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_type: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)


class ScanFileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    path: str
    language: str | None
    category: str
    size: int
    status: str
    redaction_count: int
    redaction_types: dict[str, Any]
    reason: str | None


class FileContentOut(BaseModel):
    path: str
    language: str | None
    content: str
    sanitized: bool = True