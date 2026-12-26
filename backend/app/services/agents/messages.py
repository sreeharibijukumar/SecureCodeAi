"""Structured Pydantic messages and base interface for SecureCodeAI agents.

Agents communicate strictly through serialized ``AgentMessage`` envelopes and
Pydantic payloads. Agents must NEVER call each other directly; only
``AgentOrchestrator`` dispatches messages between agents.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.services.zero_day.assessor import ZeroDayAssessment


class AgentName(StrEnum):
    ORCHESTRATOR = "orchestrator"
    DETECTION = "detection_agent"
    INVESTIGATION = "investigation_agent"
    ZERO_DAY = "zero_day_agent"
    VALIDATION = "validation_agent"
    RECOMMENDATION = "recommendation_agent"


class AgentMessage(BaseModel):
    """Structured JSON-serializable envelope passed between orchestrator and agents."""

    sender: str
    recipient: str
    message_type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str = "default"


class AgentContext(BaseModel):
    """Minimum sanitized context permitted to enter the multi-agent pipeline."""

    scan_id: int | None = None
    sanitized_files: dict[str, str] = Field(default_factory=dict)
    languages: dict[str, str | None] = Field(default_factory=dict)
    static_findings: list[dict[str, Any]] = Field(default_factory=list)
    anomaly_reports: list[dict[str, Any]] = Field(default_factory=list)
    allow_ai: bool = False


class DetectionGroup(BaseModel):
    """Group of duplicate or related findings identified by the Detection Agent."""

    group_id: str
    file_path: str
    vuln_type: str
    line_start: int
    line_end: int
    finding_indices: list[int] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    severity: str = "Medium"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    anomaly_aligned: bool = False
    needs_review: bool = False


class DetectionReport(BaseModel):
    """Structured output of the Detection Agent."""

    groups: list[DetectionGroup] = Field(default_factory=list)
    related_pairs: list[dict[str, Any]] = Field(default_factory=list)
    duplicate_count: int = 0
    anomaly_flagged_files: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class InvestigationTrace(BaseModel):
    """Source-to-sink attack path trace produced by the Investigation Agent."""

    claim_id: str
    file_path: str
    vuln_type: str
    source_line: int
    sink_line: int
    line_start: int
    line_end: int
    source_expr: str = ""
    sink_expr: str = ""
    related_functions: list[str] = Field(default_factory=list)
    attack_path: list[str] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    confidence: float = Field(default=0.6, ge=0.0, le=1.0)


class InvestigationReport(BaseModel):
    """Structured output of the Investigation Agent."""

    traces: list[InvestigationTrace] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ZeroDayAgentReport(BaseModel):
    """Structured output of the Zero-Day Assessment Agent."""

    assessments: list[ZeroDayAssessment] = Field(default_factory=list)
    candidates_count: int = 0
    notes: list[str] = Field(default_factory=list)


class ValidationClaimCheck(BaseModel):
    """Verification outcome for one claim against actual sanitized source lines."""

    agent: str
    claim_id: str
    file_path: str
    line_start: int
    line_end: int
    valid: bool
    reason: str
    needs_human_review: bool = False


class ValidationReport(BaseModel):
    """Structured output of the Validation Agent."""

    checks: list[ValidationClaimCheck] = Field(default_factory=list)
    rejected_claims: list[ValidationClaimCheck] = Field(default_factory=list)
    flagged_for_review: list[str] = Field(default_factory=list)
    valid_count: int = 0
    rejected_count: int = 0


class RecommendationItem(BaseModel):
    """Secure coding recommendation; never auto-modifies source code."""

    file_path: str
    line_start: int
    line_end: int
    vulnerability_type: str
    title: str
    guidance: str
    suggested_fix: str
    auto_applied: bool = False
    requires_human_review: bool = True

    @field_validator("auto_applied")
    @classmethod
    def _never_auto_apply(cls, value: bool) -> bool:
        if value:
            raise ValueError("RecommendationAgent must never automatically modify source code.")
        return False


class RecommendationReport(BaseModel):
    """Structured output of the Recommendation Agent."""

    recommendations: list[RecommendationItem] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class AgentDisagreement(BaseModel):
    """Preserved disagreement between agents requiring human review."""

    topic: str
    file_path: str
    agents: list[str]
    positions: dict[str, str]
    resolution: str = "Marked for human review"


class AgentStepAudit(BaseModel):
    """Execution audit record for a single orchestrator step."""

    agent_name: str
    status: Literal["completed", "retried", "failed", "timed_out"]
    attempts: int
    duration_ms: int
    error: str | None = None


class MultiAgentResult(BaseModel):
    """Complete bounded multi-agent analysis result."""

    status: Literal["completed", "partial", "failed"] = "completed"
    detection: DetectionReport = Field(default_factory=DetectionReport)
    investigation: InvestigationReport = Field(default_factory=InvestigationReport)
    zero_day: ZeroDayAgentReport = Field(default_factory=ZeroDayAgentReport)
    validation: ValidationReport = Field(default_factory=ValidationReport)
    recommendations: RecommendationReport = Field(default_factory=RecommendationReport)
    disagreements: list[AgentDisagreement] = Field(default_factory=list)
    needs_human_review: bool = False
    step_audits: list[AgentStepAudit] = Field(default_factory=list)
    message_log: list[AgentMessage] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class BaseAgent(ABC):
    """Abstract base class for isolated pipeline agents."""

    name: AgentName

    @abstractmethod
    def run(self, message: AgentMessage) -> AgentMessage:
        """Process a structured ``AgentMessage`` and return a structured reply."""
