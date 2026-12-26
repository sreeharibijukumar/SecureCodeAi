"""Minimal, line-numbered payload builders for sanitized AI requests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core.config import settings
from app.services.detection.correlation import CorrelatedFinding


@dataclass(slots=True)
class AIFile:
    """Sanitized source file input for contextual AI analysis.

    Matches positional call shape in ``scan_pipeline.py``:
    ``AIFile(s.path, s.language, sanitized_texts[s.path])``.
    """

    path: str
    language: str
    content: str


def add_line_numbers(text: str, *, start_line: int = 1, max_chars: int | None = None) -> str:
    """Format text with 1-based line numbers and enforce character truncation."""
    limit = max_chars if max_chars is not None else settings.ai_max_chars_per_file
    truncated = text[:limit] if limit and limit > 0 else text
    lines = truncated.splitlines()
    return "\n".join(f"{start_line + idx}: {line}" for idx, line in enumerate(lines))


def summarize_static_findings(findings: list[CorrelatedFinding], *, file_path: str | None = None) -> list[dict[str, Any]]:
    """Build compact JSON-serializable metadata for existing static findings."""
    items: list[dict[str, Any]] = []
    for f in findings:
        if file_path is not None and f.file_path != file_path:
            continue
        items.append(
            {
                "file_path": f.file_path,
                "vulnerability_type": f.vuln_type,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "severity": f.severity,
                "confidence": f.confidence,
                "sources": list(f.sources),
                "rule_ids": list(f.rule_ids),
            }
        )
    return items


def build_analysis_payload(
    ai_file: AIFile,
    static_findings: list[CorrelatedFinding],
    *,
    max_chars: int | None = None,
) -> dict[str, Any]:
    """Build the minimal structured payload for contextual file analysis."""
    return {
        "file_path": ai_file.path,
        "language": ai_file.language,
        "numbered_code": add_line_numbers(ai_file.content, max_chars=max_chars),
        "static_findings": summarize_static_findings(static_findings, file_path=ai_file.path),
    }


def build_explanation_payload(
    *,
    vuln_type: str,
    file_path: str,
    line_start: int,
    line_end: int,
    sanitized_snippet: str,
    message: str = "",
) -> dict[str, Any]:
    """Build the structured payload for explaining a single finding."""
    return {
        "vulnerability_type": vuln_type,
        "file_path": file_path,
        "line_start": line_start,
        "line_end": line_end,
        "message": message,
        "sanitized_snippet": sanitized_snippet[:4000],
    }
