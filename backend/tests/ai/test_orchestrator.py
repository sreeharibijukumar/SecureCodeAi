"""Tests for AIOrchestrator priority order, fallback, and fail-closed privacy gateway."""

from __future__ import annotations

from app.core.exceptions import ConflictError, ProviderError, ProviderUnavailableError
from app.services.ai.base import AIProvider, ProviderResponse, ProviderStatus
from app.services.ai.orchestrator import AIOrchestrator, normalize_order
from app.services.ai.providers.rule_based import RuleBasedProvider


class _StubProvider(AIProvider):
    def __init__(self, name: str, *, is_llm: bool = True, is_cloud: bool = False, error=None, text='{"ok": true}'):
        self.name = name
        self.display_name = name
        self.model = "stub-model"
        self.is_llm = is_llm
        self.is_cloud = is_cloud
        self._error = error
        self._text = text
        self.calls: list[str] = []

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, self.display_name, self.model, self.is_llm, self.is_cloud, True, "ok")

    def generate(self, *, system_prompt: str, user_prompt: str, json_mode=True, temperature=0.0, timeout=None):
        self.calls.append(user_prompt)
        if self._error is not None:
            raise self._error
        return ProviderResponse(self._text, self.name, self.model, self.is_llm, self.is_cloud)


def test_normalize_order_deduplicates_aliases_and_appends_fallback():
    assert normalize_order(["GROQ", "rule-based", "groq", "ollama"]) == ["groq", "fallback", "ollama"]
    assert normalize_order(["ollama"]) == ["ollama", "fallback"]
    assert normalize_order(None) == ["ollama", "groq", "fallback"]


def test_orchestrator_falls_back_when_llm_providers_fail():
    ollama = _StubProvider("ollama", error=ProviderUnavailableError("down"))
    groq = _StubProvider("groq", is_cloud=True, error=ProviderError("timeout"))
    orch = AIOrchestrator(
        {"ollama": ollama, "groq": groq, "fallback": RuleBasedProvider()},
        order=["ollama", "groq", "fallback"],
        allow_cloud=True,
        sanitizer=lambda text, **kw: text,
    )
    resp, notes = orch.generate(system_prompt="sys", user_prompt="{}")
    assert resp.provider == "fallback"
    assert resp.is_llm is False
    assert any("ollama" in n for n in notes)
    assert any("groq" in n for n in notes)


def test_orchestrator_skips_cloud_provider_when_not_allowed():
    groq = _StubProvider("groq", is_cloud=True)
    orch = AIOrchestrator(
        {"groq": groq, "fallback": RuleBasedProvider()},
        order=["groq", "fallback"],
        allow_cloud=False,
        sanitizer=lambda text, **kw: text,
    )
    resp, notes = orch.generate(system_prompt="sys", user_prompt="{}")
    assert resp.provider == "fallback"
    assert groq.calls == []
    assert any("cloud" in n.lower() for n in notes)


def test_orchestrator_blocks_llm_when_privacy_gateway_rejects_payload():
    groq = _StubProvider("groq", is_cloud=True)

    def blocking_sanitizer(text: str, **kw) -> str:
        raise ConflictError("unredacted secret detected")

    orch = AIOrchestrator(
        {"groq": groq, "fallback": RuleBasedProvider()},
        order=["groq", "fallback"],
        allow_cloud=True,
        sanitizer=blocking_sanitizer,
    )
    resp, notes = orch.generate(system_prompt="sys", user_prompt="SECRET=value")
    assert groq.calls == []
    assert orch.blocked_requests == 1
    assert resp.provider == "fallback"
    assert any("privacy gateway" in n.lower() for n in notes)


def test_orchestrator_fails_closed_when_sanitizer_unavailable(monkeypatch):
    import app.services.ai.orchestrator as orch_mod

    monkeypatch.setattr(orch_mod, "_load_privacy_sanitizer", lambda: None)
    ollama = _StubProvider("ollama", is_cloud=False)
    orch = AIOrchestrator(
        {"ollama": ollama},
        order=["ollama"],
        allow_cloud=False,
    )
    try:
        orch.generate(system_prompt="sys", user_prompt="raw code")
    except ProviderUnavailableError as exc:
        assert "privacy gateway" in str(exc).lower()
    else:
        raise AssertionError("Expected ProviderUnavailableError when sanitizer is unavailable")
    assert ollama.calls == []
    assert orch.blocked_requests == 1


def test_orchestrator_sends_sanitized_text_and_counts_redactions():
    ollama = _StubProvider("ollama", is_cloud=False)

    def fake_sanitizer(text: str, **kw) -> str:
        return text.replace("MY_RAW_SECRET", "[REDACTED_SECRET]")

    orch = AIOrchestrator(
        {"ollama": ollama, "fallback": RuleBasedProvider()},
        order=["ollama", "fallback"],
        sanitizer=fake_sanitizer,
    )
    resp, _ = orch.generate(system_prompt="sys", user_prompt="key = MY_RAW_SECRET")
    assert resp.provider == "ollama"
    assert "MY_RAW_SECRET" not in ollama.calls[0]
    assert "[REDACTED_SECRET]" in ollama.calls[0]
    assert orch.redactions == 1
