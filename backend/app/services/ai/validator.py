"""Strict validation of AI-returned findings, verdicts, and explanations."""

from __future__ import annotations

from typing import Any

from app.core.enums import DetectionSource
from app.services.detection.severity import parse_severity
from app.services.detection.standards import CATALOG, normalize_vuln_type
from app.services.detection.types import RawFinding

ALLOWED_VERDICTS: frozenset[str] = frozenset({"true_positive", "false_positive", "needs_review"})


def _valid_line_range(start: Any, end: Any, max_lines: int) -> tuple[int, int] | None:
    try:
        ls = int(start)
        le = int(end) if end is not None else ls
    except (TypeError, ValueError):
        return None
    if ls < 1 or le < ls:
        return None
    if max_lines > 0 and (ls > max_lines or le > max_lines):
        return None
    return ls, le


def validate_ai_findings(
    data: dict[str, Any],
    *,
    allowed_file_path: str,
    max_lines: int,
    provider_name: str,
) -> list[RawFinding]:
    """Validate and convert LLM-proposed findings into ``RawFinding`` objects."""
    raw_list = data.get("findings")
    if not isinstance(raw_list, list):
        return []

    validated: list[RawFinding] = []
    source_tag = f"llm:{provider_name}"

    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        file_path = str(entry.get("file_path") or allowed_file_path).strip()
        if file_path != allowed_file_path:
            continue
        vuln_type = normalize_vuln_type(entry.get("vulnerability_type") or entry.get("vuln_type") or entry.get("cwe"))
        if vuln_type is None or vuln_type not in CATALOG:
            continue
        span = _valid_line_range(entry.get("line_start"), entry.get("line_end"), max_lines)
        if span is None:
            continue
        line_start, line_end = span

        try:
            confidence = float(entry.get("confidence", 0.55))
        except (TypeError, ValueError):
            confidence = 0.55
        confidence = max(0.1, min(0.95, confidence))

        parsed_sev = parse_severity(entry.get("severity"))
        message = str(entry.get("message") or f"AI flagged potential {CATALOG[vuln_type].title}")[:300]

        validated.append(
            RawFinding(
                file_path=allowed_file_path,
                vuln_type=vuln_type,
                line_start=line_start,
                line_end=line_end,
                source=source_tag,
                detection_source=DetectionSource.LLM.value,
                rule_id=f"AI-{provider_name.upper()}-{vuln_type.upper()}",
                message=message,
                confidence=confidence,
                severity_hint=parsed_sev.value if parsed_sev else None,
                evidence=[{"kind": "llm", "provider": provider_name, "line": line_start}],
            )
        )
    return validated


def validate_ai_verdicts(
    data: dict[str, Any],
    *,
    allowed_file_path: str,
    max_lines: int,
) -> list[dict[str, Any]]:
    """Validate LLM triage verdicts attached to static findings."""
    raw_list = data.get("verdicts")
    if not isinstance(raw_list, list):
        return []

    validated: list[dict[str, Any]] = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        file_path = str(entry.get("file_path") or allowed_file_path).strip()
        if file_path != allowed_file_path:
            continue
        vuln_type = normalize_vuln_type(entry.get("vulnerability_type") or entry.get("vuln_type") or entry.get("cwe"))
        if vuln_type is None or vuln_type not in CATALOG:
            continue
        span = _valid_line_range(entry.get("line_start"), entry.get("line_end"), max_lines)
        if span is None:
            continue
        verdict = str(entry.get("verdict") or "").strip().lower()
        if verdict not in ALLOWED_VERDICTS:
            continue
        parsed_sev = parse_severity(entry.get("suggested_severity"))
        validated.append(
            {
                "file_path": allowed_file_path,
                "vuln_type": vuln_type,
                "line_start": span[0],
                "line_end": span[1],
                "verdict": verdict,
                "suggested_severity": parsed_sev.value if parsed_sev else None,
                "reason": str(entry.get("reason") or "")[:400],
            }
        )
    return validated


def validate_explanation(data: dict[str, Any]) -> dict[str, str] | None:
    """Validate a What/Why/Where/Risk/Fix explanation JSON object."""
    required = ("what", "why", "where", "risk", "fix")
    if not isinstance(data, dict):
        return None
    out: dict[str, str] = {}
    for key in required:
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            return None
        out[key] = val.strip()[:1200]
    return out
