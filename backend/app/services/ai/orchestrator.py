"""AI provider orchestrator with one centralized fail-closed privacy gateway.

All external (and LLM) outbound prompts pass through ``_sanitize_for_outbound``,
which delegates directly to Gourinandhana's ``app.services.ingestion.ai_guard.sanitize_outbound``.
If the privacy guard is unavailable or blocks the payload, outbound LLM calls are
rejected safely rather than sending raw or unverified code.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable

from app.core.exceptions import ConflictError, ProviderError, ProviderUnavailableError
from app.services.ai.base import AIProvider, ProviderResponse

logger = logging.getLogger(__name__)

VALID_PROVIDERS: frozenset[str] = frozenset({"ollama", "groq", "fallback"})
_PROVIDER_ALIASES: dict[str, str] = {
    "ollama": "ollama",
    "groq": "groq",
    "fallback": "fallback",
    "rule-based": "fallback",
    "rule_based": "fallback",
}
_REDACTED_MARKER_RE = re.compile(r"\[REDACTED_[A-Z0-9_]+\]")


def normalize_order(order: list[str] | None) -> list[str]:
    """Normalize and deduplicate a provider priority list.

    Called directly by ``app.routers.admin.update_settings``.
    Maps ``rule-based``/``rule_based`` to ``fallback`` and preserves priority order.
    """
    if not order:
        return ["ollama", "groq", "fallback"]
    normalized: list[str] = []
    for item in order:
        if not isinstance(item, str):
            continue
        canonical = _PROVIDER_ALIASES.get(item.strip().lower())
        if canonical and canonical not in normalized:
            normalized.append(canonical)
    if "fallback" not in normalized:
        normalized.append("fallback")
    return normalized


SanitizeFn = Callable[..., str]


def _load_privacy_sanitizer() -> SanitizeFn | None:
    """Import Gourinandhana's outbound privacy guard if available."""
    try:
        from app.services.ingestion.ai_guard import sanitize_outbound

        return sanitize_outbound
    except Exception:
        return None


def _count_redactions(before: str, after: str) -> int:
    return max(0, len(_REDACTED_MARKER_RE.findall(after)) - len(_REDACTED_MARKER_RE.findall(before)))


class AIOrchestrator:
    """Tries configured AI providers in priority order behind one outbound privacy guard."""

    def __init__(
        self,
        providers: dict[str, AIProvider],
        *,
        order: list[str] | None = None,
        allow_cloud: bool = False,
        timeout: float | None = None,
        sanitizer: SanitizeFn | None = None,
        strict_outbound: bool = False,
    ) -> None:
        self.providers = providers
        self.order = normalize_order(order)
        self.allow_cloud = bool(allow_cloud)
        self.timeout = timeout
        self._explicit_sanitizer = sanitizer
        self.strict_outbound = strict_outbound
        self.redactions: int = 0
        self.notes: list[str] = []
        self.blocked_requests: int = 0

    def _sanitize_for_outbound(self, text: str, *, context: str) -> str:
        """Centralized sanitized outbound path for all external/LLM requests.

        Fails closed: if Gourinandhana's ``sanitize_outbound`` is unavailable or
        raises a privacy violation, this raises ``ProviderUnavailableError`` so
        no unverified or raw source code can ever leave the system.
        """
        sanitizer = self._explicit_sanitizer or _load_privacy_sanitizer()
        if sanitizer is None:
            self.blocked_requests += 1
            logger.error("Outbound AI request blocked: privacy gateway sanitize_outbound unavailable.")
            raise ProviderUnavailableError(
                "Outbound AI request rejected: privacy gateway sanitizer is unavailable."
            )

        try:
            try:
                sanitized = sanitizer(text, context=context, strict=self.strict_outbound)
            except TypeError:
                # Backward compatibility if sanitizer accepts only (text, context=...) or (text,)
                try:
                    sanitized = sanitizer(text, context=context)
                except TypeError:
                    sanitized = sanitizer(text)
        except ConflictError as exc:
            self.blocked_requests += 1
            logger.warning("Outbound AI payload blocked by privacy gateway context=%s", context)
            raise ProviderUnavailableError(f"Outbound AI payload blocked by privacy gateway: {exc.message}") from exc
        except Exception as exc:
            self.blocked_requests += 1
            logger.warning("Outbound AI privacy check failed context=%s error=%s", context, type(exc).__name__)
            raise ProviderUnavailableError("Outbound AI request rejected: privacy sanitization failed.") from exc

        if not isinstance(sanitized, str):
            self.blocked_requests += 1
            raise ProviderUnavailableError("Outbound AI request rejected: sanitizer returned invalid output.")

        delta = _count_redactions(text, sanitized)
        if delta > 0:
            self.redactions += delta
        return sanitized

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        context: str = "ai_request",
        json_mode: bool = True,
        temperature: float = 0.0,
        timeout: float | None = None,
    ) -> tuple[ProviderResponse, list[str]]:
        """Run a prompt through the first available permitted provider.

        Returns ``(response, attempt_notes)``.
        External/LLM calls are strictly gated by ``_sanitize_for_outbound``.
        """
        attempt_notes: list[str] = []
        sanitized_prompt: str | None = None
        sanitized_system: str | None = None
        privacy_blocked = False
        privacy_reason = ""

        req_timeout = timeout if timeout is not None else self.timeout

        for name in self.order:
            provider = self.providers.get(name)
            if provider is None:
                continue

            if provider.is_cloud and not self.allow_cloud:
                attempt_notes.append(f"Skipped cloud provider '{name}' (cloud AI not permitted).")
                continue

            if provider.is_llm:
                if privacy_blocked:
                    attempt_notes.append(f"Skipped LLM provider '{name}': {privacy_reason}")
                    continue
                if sanitized_prompt is None:
                    try:
                        sanitized_system = self._sanitize_for_outbound(system_prompt, context=f"{context}:system")
                        sanitized_prompt = self._sanitize_for_outbound(user_prompt, context=context)
                    except ProviderUnavailableError as exc:
                        privacy_blocked = True
                        privacy_reason = str(exc)
                        attempt_notes.append(privacy_reason)
                        continue
                sys_to_send = sanitized_system or system_prompt
                usr_to_send = sanitized_prompt
            else:
                # Non-LLM deterministic fallback stays strictly local in-process.
                sys_to_send = system_prompt
                usr_to_send = user_prompt

            try:
                response = provider.generate(
                    system_prompt=sys_to_send,
                    user_prompt=usr_to_send,
                    json_mode=json_mode,
                    temperature=temperature,
                    timeout=req_timeout,
                )
                return response, attempt_notes
            except ProviderUnavailableError as exc:
                logger.info("AI provider '%s' unavailable: %s", name, exc)
                attempt_notes.append(f"Provider '{name}' unavailable: {exc}")
            except ProviderError as exc:
                logger.warning("AI provider '%s' failed: %s", name, exc)
                attempt_notes.append(f"Provider '{name}' failed: {exc}")
            except Exception as exc:
                logger.warning("AI provider '%s' raised unexpected %s", name, type(exc).__name__)
                attempt_notes.append(f"Provider '{name}' failed unexpectedly.")

        raise ProviderUnavailableError(
            "No AI provider could complete the request. " + " ".join(attempt_notes)
        )
