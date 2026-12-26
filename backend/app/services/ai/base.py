"""Common interface shared by all AI providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class ProviderStatus:
    """Health/availability snapshot for an AI provider."""

    name: str
    display_name: str
    model: str | None
    is_llm: bool
    is_cloud: bool
    available: bool
    detail: str


@dataclass(slots=True)
class ProviderResponse:
    """Structured result returned by ``AIProvider.generate``."""

    text: str
    provider: str
    model: str | None
    is_llm: bool
    is_cloud: bool
    raw_usage: dict[str, Any] = field(default_factory=dict)


class AIProvider(ABC):
    """Abstract base class for local, cloud, and fallback AI providers."""

    name: str
    display_name: str
    model: str | None
    is_llm: bool
    is_cloud: bool

    @abstractmethod
    def status(self) -> ProviderStatus:
        """Return availability status without leaking credentials."""

    @abstractmethod
    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_mode: bool = True,
        temperature: float = 0.0,
        timeout: float | None = None,
    ) -> ProviderResponse:
        """Execute a prompt against this provider and return a ``ProviderResponse``.

        Implementations must raise ``ProviderUnavailableError`` when unconfigured or
        unreachable and ``ProviderError`` for HTTP, timeout, or malformed responses.
        Never log ``user_prompt`` or API keys.
        """
