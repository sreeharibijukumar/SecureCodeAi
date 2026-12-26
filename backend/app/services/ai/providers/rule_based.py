"""Deterministic non-LLM rule-based fallback provider.

Always available locally without credentials or network access. Clearly flagged
with ``is_llm = False`` so callers and reports never misrepresent it as an LLM.
"""

from __future__ import annotations

import json

from app.services.ai.base import AIProvider, ProviderResponse, ProviderStatus
from app.services.ai.json_utils import safe_parse_json
from app.services.detection.explanations import build_explanation


class RuleBasedProvider(AIProvider):
    """Deterministic fallback returning structured JSON without external calls."""

    name = "fallback"
    display_name = "Rule-Based Fallback (Non-LLM)"
    model = None
    is_llm = False
    is_cloud = False

    def status(self) -> ProviderStatus:
        return ProviderStatus(
            name=self.name,
            display_name=self.display_name,
            model=None,
            is_llm=False,
            is_cloud=False,
            available=True,
            detail="Always available locally (deterministic, non-LLM).",
        )

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_mode: bool = True,
        temperature: float = 0.0,
        timeout: float | None = None,
    ) -> ProviderResponse:
        payload = safe_parse_json(user_prompt)

        # Explanation task
        if payload and "vulnerability_type" in payload and "numbered_code" not in payload:
            exp = build_explanation(
                str(payload.get("vulnerability_type") or ""),
                str(payload.get("file_path") or "unknown"),
                int(payload.get("line_start") or 1),
                int(payload.get("line_end") or payload.get("line_start") or 1),
                str(payload.get("message") or ""),
            )
            text = json.dumps(exp)
        else:
            # Analysis task: preserve static findings as needing review when no LLM ran.
            verdicts = []
            if payload and isinstance(payload.get("static_findings"), list):
                for sf in payload["static_findings"]:
                    if not isinstance(sf, dict):
                        continue
                    verdicts.append(
                        {
                            "file_path": sf.get("file_path", ""),
                            "vulnerability_type": sf.get("vulnerability_type", ""),
                            "line_start": sf.get("line_start", 1),
                            "line_end": sf.get("line_end", sf.get("line_start", 1)),
                            "verdict": "needs_review",
                            "suggested_severity": sf.get("severity"),
                            "reason": "Rule-based fallback mode: no LLM was available to verify context.",
                        }
                    )
            text = json.dumps({"findings": [], "verdicts": verdicts})

        return ProviderResponse(
            text=text,
            provider=self.name,
            model=None,
            is_llm=False,
            is_cloud=False,
            raw_usage={},
        )
