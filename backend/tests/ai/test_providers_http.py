"""Tests for Groq, Ollama, and rule-based AI providers (mocked HTTP, no live calls)."""

from __future__ import annotations

import json

import httpx
import pytest

from app.core.exceptions import ProviderError, ProviderUnavailableError
from app.services.ai.providers.groq import GroqProvider
from app.services.ai.providers.ollama import OllamaProvider
from app.services.ai.providers.rule_based import RuleBasedProvider


class _FakeResponse:
    def __init__(self, status_code: int, body=None, text: str = "") -> None:
        self.status_code = status_code
        self._body = body
        self.text = text

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=None, response=None)


class _FakeClient:
    def __init__(self, post_fn=None, get_fn=None) -> None:
        self._post_fn = post_fn
        self._get_fn = get_fn

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, *args, **kwargs):
        return self._post_fn(*args, **kwargs)

    def get(self, *args, **kwargs):
        return self._get_fn(*args, **kwargs)


# ---------------------------------------------------------------- Groq
def test_groq_missing_api_key_is_unavailable():
    provider = GroqProvider(api_key="")
    assert provider.status().available is False
    with pytest.raises(ProviderUnavailableError):
        provider.generate(system_prompt="sys", user_prompt="usr")


@pytest.mark.parametrize("status_code,exc_type", [
    (401, ProviderUnavailableError),
    (429, ProviderUnavailableError),
    (500, ProviderError),
    (400, ProviderError),
])
def test_groq_http_errors(monkeypatch, status_code, exc_type):
    monkeypatch.setattr(
        httpx, "Client", lambda timeout: _FakeClient(post_fn=lambda *a, **kw: _FakeResponse(status_code, {}))
    )
    provider = GroqProvider(api_key="test-key-placeholder")
    with pytest.raises(exc_type):
        provider.generate(system_prompt="sys", user_prompt="usr")


def test_groq_timeout_connect_and_malformed_json(monkeypatch):
    def raise_timeout(*a, **kw):
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(httpx, "Client", lambda timeout: _FakeClient(post_fn=raise_timeout))
    provider = GroqProvider(api_key="test-key-placeholder")
    with pytest.raises(ProviderError, match="timed out"):
        provider.generate(system_prompt="sys", user_prompt="usr")

    def raise_connect(*a, **kw):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx, "Client", lambda timeout: _FakeClient(post_fn=raise_connect))
    with pytest.raises(ProviderUnavailableError):
        provider.generate(system_prompt="sys", user_prompt="usr")

    monkeypatch.setattr(
        httpx,
        "Client",
        lambda timeout: _FakeClient(post_fn=lambda *a, **kw: _FakeResponse(200, ValueError("bad json"))),
    )
    with pytest.raises(ProviderError, match="malformed JSON"):
        provider.generate(system_prompt="sys", user_prompt="usr")


def test_groq_valid_response(monkeypatch):
    body = {"choices": [{"message": {"content": '{"findings": [], "verdicts": []}'}}], "usage": {"total_tokens": 10}}
    monkeypatch.setattr(
        httpx, "Client", lambda timeout: _FakeClient(post_fn=lambda *a, **kw: _FakeResponse(200, body))
    )
    provider = GroqProvider(api_key="test-key-placeholder")
    resp = provider.generate(system_prompt="sys", user_prompt="usr")
    assert resp.provider == "groq"
    assert resp.is_llm is True
    assert resp.is_cloud is True
    assert json.loads(resp.text) == {"findings": [], "verdicts": []}


# ---------------------------------------------------------------- Ollama
@pytest.mark.parametrize("status_code,exc_type", [
    (404, ProviderUnavailableError),
    (500, ProviderError),
    (400, ProviderError),
])
def test_ollama_http_errors(monkeypatch, status_code, exc_type):
    monkeypatch.setattr(
        httpx, "Client", lambda timeout: _FakeClient(post_fn=lambda *a, **kw: _FakeResponse(status_code, {}))
    )
    provider = OllamaProvider(base_url="http://localhost:11434", model="qwen2.5-coder:1.5b")
    with pytest.raises(exc_type):
        provider.generate(system_prompt="sys", user_prompt="usr")


def test_ollama_timeout_connect_and_malformed_json(monkeypatch):
    def raise_timeout(*a, **kw):
        raise httpx.TimeoutException("timeout")

    monkeypatch.setattr(httpx, "Client", lambda timeout: _FakeClient(post_fn=raise_timeout))
    provider = OllamaProvider()
    with pytest.raises(ProviderError, match="timed out"):
        provider.generate(system_prompt="sys", user_prompt="usr")

    def raise_connect(*a, **kw):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx, "Client", lambda timeout: _FakeClient(post_fn=raise_connect))
    with pytest.raises(ProviderUnavailableError):
        provider.generate(system_prompt="sys", user_prompt="usr")

    monkeypatch.setattr(
        httpx,
        "Client",
        lambda timeout: _FakeClient(post_fn=lambda *a, **kw: _FakeResponse(200, ValueError("bad json"))),
    )
    with pytest.raises(ProviderError, match="malformed JSON"):
        provider.generate(system_prompt="sys", user_prompt="usr")


def test_ollama_valid_response(monkeypatch):
    body = {"message": {"content": '{"findings": [], "verdicts": []}'}, "prompt_eval_count": 5, "eval_count": 8}
    monkeypatch.setattr(
        httpx, "Client", lambda timeout: _FakeClient(post_fn=lambda *a, **kw: _FakeResponse(200, body))
    )
    provider = OllamaProvider()
    resp = provider.generate(system_prompt="sys", user_prompt="usr")
    assert resp.provider == "ollama"
    assert resp.is_llm is True
    assert resp.is_cloud is False
    assert resp.raw_usage == {"prompt_tokens": 5, "completion_tokens": 8}


# ---------------------------------------------------------------- Rule-based fallback
def test_rule_based_fallback_for_analysis_and_explanation():
    provider = RuleBasedProvider()
    assert provider.status().available is True
    assert provider.is_llm is False

    analysis_prompt = json.dumps({
        "numbered_code": "1: print(1)",
        "static_findings": [
            {"file_path": "a.py", "vulnerability_type": "sql_injection", "line_start": 1, "line_end": 1, "severity": "High"}
        ],
    })
    resp = provider.generate(system_prompt="sys", user_prompt=analysis_prompt)
    data = json.loads(resp.text)
    assert resp.provider == "fallback"
    assert resp.is_llm is False
    assert data["findings"] == []
    assert data["verdicts"][0]["verdict"] == "needs_review"

    explain_prompt = json.dumps({
        "vulnerability_type": "xss",
        "file_path": "v.py",
        "line_start": 4,
        "line_end": 4,
        "message": "unescaped output",
    })
    exp_resp = provider.generate(system_prompt="sys", user_prompt=explain_prompt)
    exp = json.loads(exp_resp.text)
    assert set(exp.keys()) == {"what", "why", "where", "risk", "fix"}
