"""Shared data structures for the static vulnerability detection package."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.enums import DetectionSource


@dataclass(slots=True)
class SourceFile:
    """A source file passed into detection engines.

    Matches the positional call shape used by ``scan_pipeline``:
    ``SourceFile(scan_file.path, scan_file.language, text)``.
    """

    path: str
    language: str
    text: str


@dataclass(slots=True)
class RawFinding:
    """An uncorrelated finding emitted by a single detection engine."""

    file_path: str
    vuln_type: str
    line_start: int
    line_end: int
    source: str  # e.g. "python_ast", "pattern_rules", "secret_rules", "semgrep", "llm:ollama"
    detection_source: str = DetectionSource.SAST.value  # SAST | AST | LLM | Hybrid
    rule_id: str = ""
    message: str = ""
    confidence: float = 0.7
    evidence: list[dict[str, Any]] = field(default_factory=list)
    severity_hint: str | None = None
    attrs: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.line_start = max(1, int(self.line_start))
        self.line_end = max(self.line_start, int(self.line_end))
        self.confidence = max(0.0, min(1.0, float(self.confidence)))


@dataclass(slots=True)
class DetectionResult:
    """Aggregate output from running one or more static detection engines."""

    findings: list[RawFinding] = field(default_factory=list)
    engines_used: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    partial: bool = False
