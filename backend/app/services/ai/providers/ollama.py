"""Local Ollama AI provider implementation using httpx."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import settings
from app.core.exceptions import ProviderError, ProviderUnavailableError
from app.services.ai.base import AIProvider, ProviderResponse, ProviderStatus

logger = logging.getLogger(__name__)


class OllamaProvider(AIProvider):
    """Calls a locally hosted Ollama server (private, non-cloud)."""

    name = "ollama"
    display_name = "Ollama (Local)"
    is_llm = True
    is_cloud = False

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.timeout = float(timeout if timeout is not None else settings.ai_timeout_seconds)

    def status(self) -> ProviderStatus:
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                resp.raise_for_status()
                data = resp.json()
            models = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict)]
            matched = any(self.model == m or m.startswith(f"{self.model}:") for m in models)
            detail = (
                f"Model '{self.model}' is ready."
                if matched
                else f"Ollama reachable, but model '{self.model}' was not listed."
            )
            return ProviderStatus(
                name=self.name,
                display_name=self.display_name,
                model=self.model,
                is_llm=True,
                is_cloud=False,
                available=True if matched or models else False,
                detail=detail,
            )
        except httpx.HTTPError:
            return ProviderStatus(
                name=self.name,
                display_name=self.display_name,
                model=self.model,
                is_llm=True,
                is_cloud=False,
                available=False,
                detail="Ollama server is unreachable.",
            )
        except ValueError:
            return ProviderStatus(
                name=self.name,
                display_name=self.display_name,
                model=self.model,
                is_llm=True,
                is_cloud=False,
                available=False,
                detail="Ollama returned invalid status JSON.",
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
        payload: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {"temperature": temperature},
        }
        if json_mode:
            payload["format"] = "json"

        req_timeout = float(timeout if timeout is not None else self.timeout)
        try:
            with httpx.Client(timeout=req_timeout) as client:
                resp = client.post(f"{self.base_url}/api/chat", json=payload)
        except httpx.TimeoutException as exc:
            logger.warning("Ollama request timed out after %.1fs", req_timeout)
            raise ProviderError(f"Ollama request timed out after {req_timeout:.1f}s.") from exc
        except httpx.ConnectError as exc:
            logger.warning("Ollama connection failed")
            raise ProviderUnavailableError("Ollama server is unreachable.") from exc
        except httpx.HTTPError as exc:
            logger.warning("Ollama transport error: %s", type(exc).__name__)
            raise ProviderUnavailableError("Ollama transport error.") from exc

        if resp.status_code == 404:
            raise ProviderUnavailableError(f"Ollama model '{self.model}' not found.")
        if resp.status_code >= 500:
            raise ProviderError(f"Ollama server error (HTTP {resp.status_code}).")
        if resp.status_code >= 400:
            raise ProviderError(f"Ollama request rejected (HTTP {resp.status_code}).")

        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderError("Ollama returned malformed JSON response.") from exc

        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise ProviderError("Ollama returned an empty message payload.")

        usage: dict[str, Any] = {}
        if isinstance(data.get("prompt_eval_count"), int):
            usage["prompt_tokens"] = data["prompt_eval_count"]
        if isinstance(data.get("eval_count"), int):
            usage["completion_tokens"] = data["eval_count"]

        return ProviderResponse(
            text=content,
            provider=self.name,
            model=self.model,
            is_llm=True,
            is_cloud=False,
            raw_usage=usage,
        )
