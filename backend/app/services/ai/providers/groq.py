"""Groq cloud AI provider implementation using httpx and OpenAI-compatible API."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import settings
from app.core.exceptions import ProviderError, ProviderUnavailableError
from app.services.ai.base import AIProvider, ProviderResponse, ProviderStatus

logger = logging.getLogger(__name__)


class GroqProvider(AIProvider):
    """Calls the Groq Chat Completions API using ``GROQ_API_KEY`` from settings/env.

    Never hardcodes or logs API keys or outbound source code.
    """

    name = "groq"
    display_name = "Groq (Cloud API)"
    is_llm = True
    is_cloud = True

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self._api_key = (settings.groq_api_key if api_key is None else api_key).strip()
        self.base_url = (base_url or settings.groq_base_url).rstrip("/")
        self.model = model or settings.groq_model
        self.timeout = float(timeout if timeout is not None else settings.ai_timeout_seconds)

    def status(self) -> ProviderStatus:
        if not self._api_key:
            return ProviderStatus(
                name=self.name,
                display_name=self.display_name,
                model=self.model,
                is_llm=True,
                is_cloud=True,
                available=False,
                detail="GROQ_API_KEY is not configured.",
            )
        return ProviderStatus(
            name=self.name,
            display_name=self.display_name,
            model=self.model,
            is_llm=True,
            is_cloud=True,
            available=True,
            detail="Configured (used only when cloud AI is enabled globally and per scan).",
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
        if not self._api_key:
            raise ProviderUnavailableError("GROQ_API_KEY is not configured.")

        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        req_timeout = float(timeout if timeout is not None else self.timeout)
        try:
            with httpx.Client(timeout=req_timeout) as client:
                resp = client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            logger.warning("Groq request timed out after %.1fs", req_timeout)
            raise ProviderError(f"Groq request timed out after {req_timeout:.1f}s.") from exc
        except httpx.ConnectError as exc:
            logger.warning("Groq connection failed")
            raise ProviderUnavailableError("Groq API is unreachable.") from exc
        except httpx.HTTPError as exc:
            logger.warning("Groq transport error: %s", type(exc).__name__)
            raise ProviderUnavailableError("Groq transport error.") from exc

        if resp.status_code in {401, 403}:
            raise ProviderUnavailableError(f"Groq authentication failed (HTTP {resp.status_code}).")
        if resp.status_code == 429:
            raise ProviderUnavailableError("Groq rate limit or quota exceeded (HTTP 429).")
        if resp.status_code >= 500:
            raise ProviderError(f"Groq service error (HTTP {resp.status_code}).")
        if resp.status_code >= 400:
            raise ProviderError(f"Groq request rejected (HTTP {resp.status_code}).")

        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderError("Groq returned malformed JSON response.") from exc

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise ProviderError("Groq response contained no choices.")
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise ProviderError("Groq response contained empty message content.")

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return ProviderResponse(
            text=content,
            provider=self.name,
            model=self.model,
            is_llm=True,
            is_cloud=True,
            raw_usage=usage,
        )
