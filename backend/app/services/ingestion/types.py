"""Shared data structures for code intake, classification, privacy gateway, and workspace."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class IntakeFile:
    """Represents a single validated file received by the intake layer."""

    path: str
    content_bytes: bytes
    size: int
    sha256: str
    file_id: str
    language: str | None = None
    file_type: str = "source"  # source | config | documentation | binary
    category: str = "source"  # source | config | sensitive_config | documentation | binary
    text: str | None = None
    encoding: str | None = None
    is_binary: bool = False
    is_supported: bool = True
    rejection_reason: str | None = None


@dataclass(slots=True)
class IntakeResult:
    """Normalized intake payload passed from intake handlers to the scan pipeline."""

    source_type: str
    source_ref: str | None
    files: list[IntakeFile] = field(default_factory=list)
    rejected_files: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)


@dataclass(slots=True)
class SecretMatch:
    """Non-exposing metadata describing a detected secret span.

    Note: ``__repr__`` intentionally omits any secret material. Span indices refer
    to character offsets in the source text for redaction only.
    """

    rule_id: str
    secret_type: str
    line: int
    col_start: int
    col_end: int
    start_offset: int
    end_offset: int
    severity: str
    confidence: float
    placeholder: str
    entropy: float = 0.0
    context: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize location and classification metadata without any secret value."""
        return {
            "rule_id": self.rule_id,
            "secret_type": self.secret_type,
            "line": self.line,
            "col_start": self.col_start,
            "col_end": self.col_end,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "placeholder": self.placeholder,
            "entropy": round(self.entropy, 3),
        }

    def __repr__(self) -> str:
        return (
            f"SecretMatch(rule_id={self.rule_id!r}, secret_type={self.secret_type!r}, "
            f"line={self.line}, col={self.col_start}:{self.col_end})"
        )


@dataclass(slots=True)
class RedactionResult:
    """Sanitized source output plus non-secret audit metadata."""

    sanitized_text: str
    redaction_count: int
    redaction_types: dict[str, int] = field(default_factory=dict)
    locations: list[dict[str, Any]] = field(default_factory=list)
    requires_human_review: bool = False


@dataclass(slots=True)
class FileClassification:
    """Result of classifying and safely preprocessing a single file."""

    path: str
    language: str | None
    file_type: str  # source | config | documentation | binary
    category: str  # source | config | sensitive_config | documentation | binary
    is_binary: bool
    is_analyzable: bool
    contains_sensitive_hint: bool
    requires_human_review: bool
    encoding: str | None
    normalized_text: str | None
    reason: str | None = None


@dataclass(slots=True)
class ProcessedFileRecord:
    """Per-file outcome returned by the privacy gateway for DB persistence."""

    path: str
    language: str | None
    category: str
    size: int
    sha256: str
    file_id: str
    status: str  # analyzed | redacted | pending_decision | excluded
    redaction_count: int = 0
    redaction_types: dict[str, int] = field(default_factory=dict)
    locations: list[dict[str, Any]] = field(default_factory=list)
    requires_human_review: bool = False
    reason: str | None = None


@dataclass(slots=True)
class PrivacyGatewayResult:
    """Aggregate privacy gateway output for an entire scan intake."""

    file_records: list[ProcessedFileRecord] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    files_total: int = 0
    files_analyzed: int = 0
    files_excluded: int = 0
    redactions_total: int = 0
    requires_decision: bool = False
    privacy_summary: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
