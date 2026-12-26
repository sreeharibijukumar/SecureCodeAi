"""Finding explanation service using AI orchestrator with deterministic fallback."""

from __future__ import annotations

from app.core.exceptions import ProviderError, ProviderUnavailableError
from app.services.ai.json_utils import parse_json_object
from app.services.ai.orchestrator import AIOrchestrator
from app.services.ai.payloads import build_explanation_payload
from app.services.ai.prompts import EXPLANATION_SYSTEM_PROMPT, build_explanation_user_prompt
from app.services.ai.validator import validate_explanation
from app.services.detection.explanations import build_explanation


def explain_finding(
    orchestrator: AIOrchestrator,
    *,
    vuln_type: str,
    file_path: str,
    line_start: int,
    line_end: int,
    sanitized_snippet: str,
    message: str = "",
) -> dict[str, object]:
    """Generate a validated What/Why/Where/Risk/Fix explanation for a finding.

    Falls back to deterministic rules whenever providers fail or emit invalid JSON.
    """
    payload = build_explanation_payload(
        vuln_type=vuln_type,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        sanitized_snippet=sanitized_snippet,
        message=message,
    )
    user_prompt = build_explanation_user_prompt(payload)
    try:
        response, notes = orchestrator.generate(
            system_prompt=EXPLANATION_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            context=f"explain:{file_path}:{line_start}",
            json_mode=True,
            temperature=0.0,
        )
        parsed = parse_json_object(response.text)
        validated = validate_explanation(parsed)
        if validated is not None:
            return {
                "explanation": validated,
                "provider": response.provider,
                "is_llm": response.is_llm,
                "notes": notes,
            }
        notes.append(f"Provider '{response.provider}' returned an incomplete explanation; used deterministic fallback.")
    except (ProviderError, ProviderUnavailableError) as exc:
        notes = [f"AI explanation unavailable ({exc}); used deterministic fallback."]

    return {
        "explanation": build_explanation(vuln_type, file_path, line_start, line_end, message),
        "provider": "fallback",
        "is_llm": False,
        "notes": notes,
    }
