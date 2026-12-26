"""Contextual AI vulnerability analysis over sanitized source files."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from app.core.config import settings
from app.core.exceptions import ProviderError, ProviderUnavailableError
from app.services.ai.json_utils import parse_json_object
from app.services.ai.orchestrator import AIOrchestrator
from app.services.ai.payloads import AIFile, build_analysis_payload
from app.services.ai.prompts import ANALYSIS_SYSTEM_PROMPT, build_analysis_user_prompt
from app.services.ai.validator import validate_ai_findings, validate_ai_verdicts
from app.services.detection.correlation import CorrelatedFinding
from app.services.detection.types import RawFinding

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class AIAnalysisResult:
    """Result shape consumed directly by ``scan_pipeline._run``."""

    raw_findings: list[RawFinding] = field(default_factory=list)
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    status: str = "completed"  # completed | partial | fallback | failed
    provider: str | None = None
    is_llm: bool = False
    notes: list[str] = field(default_factory=list)


def run_ai_analysis(
    orchestrator: AIOrchestrator,
    files: list[AIFile],
    static_findings: list[CorrelatedFinding],
    *,
    max_files: int | None = None,
    max_chars_per_file: int | None = None,
) -> AIAnalysisResult:
    """Run privacy-guarded contextual AI analysis across sanitized files."""
    if not files:
        return AIAnalysisResult(status="completed", notes=["No source files eligible for AI analysis."])

    file_limit = max_files if max_files is not None else settings.ai_max_files
    char_limit = max_chars_per_file if max_chars_per_file is not None else settings.ai_max_chars_per_file
    selected = files[:file_limit]

    notes: list[str] = []
    if len(files) > len(selected):
        notes.append(f"AI analysis limited to first {len(selected)} of {len(files)} source files.")

    raw_findings: list[RawFinding] = []
    verdicts: list[dict[str, Any]] = []
    providers_used: list[str] = []
    any_llm = False
    any_error = False

    for ai_file in selected:
        if not ai_file.content.strip():
            continue
        payload = build_analysis_payload(ai_file, static_findings, max_chars=char_limit)
        user_prompt = build_analysis_user_prompt(payload)
        max_lines = max(1, len(ai_file.content.splitlines()))

        try:
            response, attempt_notes = orchestrator.generate(
                system_prompt=ANALYSIS_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                context=f"analysis:{ai_file.path}",
                json_mode=True,
                temperature=0.0,
            )
            notes.extend(n for n in attempt_notes if n not in notes)
        except ProviderUnavailableError as exc:
            any_error = True
            notes.append(str(exc))
            continue

        if response.provider not in providers_used:
            providers_used.append(response.provider)
        if response.is_llm:
            any_llm = True

        try:
            parsed = parse_json_object(response.text)
        except ProviderError as exc:
            any_error = True
            logger.warning("Malformed AI JSON for %s from provider=%s", ai_file.path, response.provider)
            notes.append(f"Invalid AI JSON from '{response.provider}' on {ai_file.path}: {exc}")
            continue

        raw_findings.extend(
            validate_ai_findings(
                parsed,
                allowed_file_path=ai_file.path,
                max_lines=max_lines,
                provider_name=response.provider,
            )
        )
        verdicts.extend(
            validate_ai_verdicts(
                parsed,
                allowed_file_path=ai_file.path,
                max_lines=max_lines,
            )
        )

    primary_provider = providers_used[0] if providers_used else None
    if not providers_used:
        status = "failed"
    elif any_error:
        status = "partial"
    elif not any_llm:
        status = "fallback"
    else:
        status = "completed"

    return AIAnalysisResult(
        raw_findings=raw_findings,
        verdicts=verdicts,
        status=status,
        provider=primary_provider,
        is_llm=any_llm,
        notes=notes,
    )


__all__ = ["AIAnalysisResult", "AIFile", "run_ai_analysis"]
