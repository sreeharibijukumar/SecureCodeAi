"""Integration tests for AI analysis and explanation workflows."""

from __future__ import annotations

from app.services.ai.analysis import AIFile, run_ai_analysis
from app.services.ai.base import AIProvider, ProviderResponse, ProviderStatus
from app.services.ai.explain import explain_finding
from app.services.ai.orchestrator import AIOrchestrator
from app.services.ai.providers.rule_based import RuleBasedProvider


class _StaticResponseProvider(AIProvider):
    def __init__(self, name: str, text: str) -> None:
        self.name = name
        self.display_name = name
        self.model = "mock"
        self.is_llm = True
        self.is_cloud = False
        self._text = text

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, self.display_name, self.model, True, False, True, "ok")

    def generate(self, **kwargs) -> ProviderResponse:
        return ProviderResponse(self._text, self.name, self.model, True, False)


def test_run_ai_analysis_with_rule_based_fallback():
    orch = AIOrchestrator({"fallback": RuleBasedProvider()}, order=["fallback"])
    res = run_ai_analysis(orch, [AIFile("app.py", "python", "x = 1\n")], [])
    assert res.status == "fallback"
    assert res.provider == "fallback"
    assert res.is_llm is False
    assert res.raw_findings == []


def test_run_ai_analysis_handles_malformed_json_gracefully():
    bad_llm = _StaticResponseProvider("ollama", "not valid json {{{")
    orch = AIOrchestrator(
        {"ollama": bad_llm},
        order=["ollama"],
        sanitizer=lambda text, **kw: text,
    )
    res = run_ai_analysis(orch, [AIFile("app.py", "python", "x = 1\n")], [])
    assert res.status == "partial"
    assert any("Invalid AI JSON" in n for n in res.notes)


def test_explain_finding_falls_back_on_malformed_json():
    bad_llm = _StaticResponseProvider("ollama", '{"what": "incomplete only"}')
    orch = AIOrchestrator(
        {"ollama": bad_llm},
        order=["ollama"],
        sanitizer=lambda text, **kw: text,
    )
    result = explain_finding(
        orch,
        vuln_type="sql_injection",
        file_path="app.py",
        line_start=5,
        line_end=5,
        sanitized_snippet='cursor.execute(f"SELECT {x}")',
    )
    assert result["provider"] == "fallback"
    assert result["is_llm"] is False
    assert set(result["explanation"].keys()) == {"what", "why", "where", "risk", "fix"}
