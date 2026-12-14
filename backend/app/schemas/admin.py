from __future__ import annotations
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    action: str
    resource_type: str | None
    resource_id: str | None
    ip_address: str | None
    detail: dict[str, Any]
    created_at: datetime


class AdminSettingsOut(BaseModel):
    ai_allow_cloud: bool
    ai_provider_order: list[str]


class AdminSettingsIn(BaseModel):
    ai_allow_cloud: bool | None = None
    ai_provider_order: list[str] | None = Field(default=None, max_length=3)


class AdminStatsOut(BaseModel):
    """Aggregate numbers only - admins cannot read other users' scans or code."""

    users: int
    active_users: int
    projects: int
    scans: int
    scans_by_status: dict[str, int]
    findings: int
    findings_by_severity: dict[str, int]
    patches_applied: int
    verifications_by_result: dict[str, int]
    workspaces_active: int


class ProviderStatusOut(BaseModel):
    name: str
    display_name: str
    model: str | None
    is_llm: bool
    is_cloud: bool
    available: bool
    detail: str


class ProvidersOut(BaseModel):
    providers: list[ProviderStatusOut]
    cloud_allowed_globally: bool
    order: list[str]


class DashboardOut(BaseModel):
    scans_total: int
    findings_total: int
    open_findings: int
    fixed_findings: int
    redactions_total: int
    by_severity: dict[str, int]
    by_type: dict[str, int]
    by_status: dict[str, int]
    recent_scans: list[dict[str, Any]]