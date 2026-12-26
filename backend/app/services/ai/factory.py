"""Factory functions constructing configured AI providers and orchestrators."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.core.config import settings
from app.core.enums import AIMode
from app.services.ai.base import AIProvider
from app.services.ai.orchestrator import AIOrchestrator, normalize_order
from app.services.ai.providers import GroqProvider, OllamaProvider, RuleBasedProvider

if TYPE_CHECKING:
    from sqlalchemy.orm import Session


def build_providers() -> dict[str, AIProvider]:
    """Instantiate all supported AI providers from runtime settings/environment."""
    return {
        "ollama": OllamaProvider(),
        "groq": GroqProvider(),
        "fallback": RuleBasedProvider(),
    }


def build_orchestrator(
    db: Session,
    *,
    mode: str = AIMode.AUTO.value,
    allow_cloud: bool = False,
) -> AIOrchestrator:
    """Build an ``AIOrchestrator`` respecting global admin policy and scan options.

    Matches the exact call shape in ``scan_pipeline.py``:
    ``build_orchestrator(db, mode=options["ai_mode"], allow_cloud=options["allow_cloud"])``.
    """
    from app.services import system_settings

    providers = build_providers()
    global_cloud = system_settings.effective_ai_allow_cloud(db)
    effective_cloud = bool(global_cloud and allow_cloud)
    configured_order = normalize_order(system_settings.effective_ai_provider_order(db))

    normalized_mode = (mode or AIMode.AUTO.value).lower()
    if normalized_mode == AIMode.OLLAMA.value:
        order = ["ollama", "fallback"]
    elif normalized_mode == AIMode.GROQ.value:
        order = ["groq", "fallback"]
    elif normalized_mode == AIMode.FALLBACK.value:
        order = ["fallback"]
    elif normalized_mode == AIMode.NONE.value:
        order = ["fallback"]
    else:
        order = configured_order

    return AIOrchestrator(
        providers,
        order=order,
        allow_cloud=effective_cloud,
        timeout=settings.ai_timeout_seconds,
    )


def list_provider_statuses(db: Session) -> dict[str, Any]:
    """Return status metadata matching ``ProvidersOut`` schema."""
    from app.services import system_settings

    providers = build_providers()
    statuses = [p.status() for p in providers.values()]
    return {
        "providers": [
            {
                "name": s.name,
                "display_name": s.display_name,
                "model": s.model,
                "is_llm": s.is_llm,
                "is_cloud": s.is_cloud,
                "available": s.available,
                "detail": s.detail,
            }
            for s in statuses
        ],
        "cloud_allowed_globally": system_settings.effective_ai_allow_cloud(db),
        "order": normalize_order(system_settings.effective_ai_provider_order(db)),
    }
