"""Tests for Multi-Agent Intelligence: all 5 agents, validation, bounded retries/timeouts, and privacy."""

from __future__ import annotations

import time
from typing import Any

import pytest
from pydantic import ValidationError

from app.core.exceptions import ConflictError
from app.services.agents import (
    AgentMessage,
    AgentName,
    AgentOrchestrator,
    BaseAgent,
    DetectionAgent,
    InvestigationAgent,
    RecommendationItem,
    ValidationAgent,
    ZeroDayAgent,
)
from app.services.detection import SourceFile, correlate, run_detection


def _correlated_dicts(path: str, lang: str, code: str) -> list[dict[str, Any]]:
    res = run_detection([SourceFile(path, lang, code)], use_semgrep=False)
    corr = correlate(res.findings, {path: code})
    return [
        {
            "file_path": f.file_path,
            "vulnerability_type": f.vuln_type,
            "line_start": f.line_start,
            "line_end": f.line_end,
            "severity": f.severity,
            "confidence": f.confidence,
            "sources": f.sources,
            "rule_ids": f.rule_ids,
            "evidence": f.evidence,
            "needs_review": f.needs_review,
            "attrs": f.attrs,
        }
        for f in corr
    ]


def test_full_five_agent_pipeline_end_to_end():
    code = (
        "import sqlite3\n"
        "def fetch_user(user_id):\n"
        "    cur = sqlite3.connect('db.sqlite').cursor()\n"
        "    cur.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "    return cur.fetchall()\n"
    )
    findings = _correlated_dicts("app.py", "python", code)
    # Add an intentional duplicate to verify DetectionAgent deduplication
    findings.append(dict(findings[0]))

    orch = AgentOrchestrator(step_timeout_seconds=5.0, max_retries=1)
    result = orch.run(
        sanitized_files={"app.py": code},
        languages={"app.py": "python"},
        static_findings=findings,
    )

    assert result.status == "completed"
    assert len(result.step_audits) == 5
    assert [a.agent_name for a in result.step_audits] == [
        AgentName.DETECTION.value,
        AgentName.INVESTIGATION.value,
        AgentName.ZERO_DAY.value,
        AgentName.VALIDATION.value,
        AgentName.RECOMMENDATION.value,
    ]
    assert result.detection.duplicate_count == 1
    assert len(result.detection.groups) == 1
    assert len(result.investigation.traces) == 1
    assert "fetch_user" in result.investigation.traces[0].related_functions
    assert result.validation.valid_count >= 1
    assert result.validation.rejected_count == 0
    assert len(result.recommendations.recommendations) == 1
    assert result.recommendations.recommendations[0].auto_applied is False


def test_validation_agent_rejects_nonexistent_lines_missing_files_and_unsupported_claims():
    validator = ValidationAgent()
    msg = AgentMessage(
        sender="orchestrator",
        recipient=AgentName.VALIDATION.value,
        message_type="run_validation",
        payload={
            "context": {
                "sanitized_files": {"app.py": "line1\nline2\nline3\n"},
                "languages": {"app.py": "python"},
            },
            "detection": {
                "groups": [
                    {
                        "group_id": "det-bad-line",
                        "file_path": "app.py",
                        "vuln_type": "sql_injection",
                        "line_start": 99,
                        "line_end": 100,
                        "finding_indices": [0],
                        "sources": ["python_ast"],
                    },
                    {
                        "group_id": "det-missing-file",
                        "file_path": "ghost.py",
                        "vuln_type": "xss",
                        "line_start": 1,
                        "line_end": 1,
                        "finding_indices": [1],
                        "sources": ["python_ast"],
                    },
                    {
                        "group_id": "det-no-evidence",
                        "file_path": "app.py",
                        "vuln_type": "xss",
                        "line_start": 2,
                        "line_end": 2,
                        "finding_indices": [],
                        "sources": [],
                    },
                ]
            },
            "investigation": {"traces": []},
            "zero_day": {"assessments": []},
            "extra_claims": [
                {
                    "agent": "llm_claim",
                    "claim_id": "ext-bad",
                    "file_path": "app.py",
                    "line_start": 0,
                    "line_end": 1,
                    "evidence": True,
                }
            ],
        },
    )
    reply = validator.run(msg)
    report = reply.payload
    assert report["valid_count"] == 0
    assert report["rejected_count"] == 4
    assert len(report["rejected_claims"]) == 4
    assert all(c["needs_human_review"] is True for c in report["rejected_claims"])


def test_agent_timeout_and_retry_limits():
    class _SlowAgent(BaseAgent):
        name = AgentName.INVESTIGATION

        def __init__(self) -> None:
            self.calls = 0

        def run(self, message: AgentMessage) -> AgentMessage:
            self.calls += 1
            time.sleep(0.35)
            return AgentMessage(sender=self.name.value, recipient="orchestrator", message_type="investigation_report")

    slow = _SlowAgent()
    orch = AgentOrchestrator(step_timeout_seconds=0.05, max_retries=1, investigation_agent=slow)
    result = orch.run(sanitized_files={"a.py": "x = 1\n"}, languages={"a.py": "python"})

    # 1 initial attempt + 1 retry = 2 calls max
    assert slow.calls == 2
    inv_audit = next(a for a in result.step_audits if a.agent_name == AgentName.INVESTIGATION.value)
    assert inv_audit.status == "timed_out"
    assert inv_audit.attempts == 2
    assert result.status == "partial"
    assert result.needs_human_review is True


def test_malformed_agent_response_retried_once_and_flagged():
    class _MalformedAgent(BaseAgent):
        name = AgentName.DETECTION

        def __init__(self) -> None:
            self.calls = 0

        def run(self, message: AgentMessage):
            self.calls += 1
            return {"not": "an AgentMessage"}  # malformed response

    bad = _MalformedAgent()
    orch = AgentOrchestrator(step_timeout_seconds=2.0, max_retries=1, detection_agent=bad)
    result = orch.run(sanitized_files={"a.py": "x = 1\n"})

    assert bad.calls == 2
    det_audit = result.step_audits[0]
    assert det_audit.status == "failed"
    assert det_audit.attempts == 2
    assert result.status == "partial"
    assert result.needs_human_review is True


def test_orchestrator_prevents_recursive_calls():
    class _RecursiveAgent(BaseAgent):
        name = AgentName.DETECTION

        def __init__(self) -> None:
            self.orch: AgentOrchestrator | None = None

        def run(self, message: AgentMessage) -> AgentMessage:
            assert self.orch is not None
            self.orch.run(sanitized_files={"a.py": "x = 1\n"})
            return AgentMessage(sender=self.name.value, recipient="orchestrator", message_type="detection_report")

    rec = _RecursiveAgent()
    orch = AgentOrchestrator(max_retries=0, detection_agent=rec)
    rec.orch = orch
    result = orch.run(sanitized_files={"a.py": "x = 1\n"})

    det_audit = result.step_audits[0]
    assert det_audit.status == "failed"
    assert "Recursive" in (det_audit.error or "")
    assert result.needs_human_review is True


def test_disagreements_preserved_and_recommendation_never_auto_applies():
    with pytest.raises(ValidationError):
        RecommendationItem(
            file_path="a.py",
            line_start=1,
            line_end=1,
            vulnerability_type="xss",
            title="XSS",
            guidance="Escape",
            suggested_fix="escape()",
            auto_applied=True,
        )

    code = "def f(x):\n    return eval(x)\n"
    uncertain_finding = [
        {
            "file_path": "a.py",
            "vulnerability_type": "xss",
            "line_start": 2,
            "line_end": 2,
            "confidence": 0.45,
            "needs_review": True,
            "sources": ["llm:ollama"],
            "evidence": [{"kind": "llm", "line": 2}],
        }
    ]
    orch = AgentOrchestrator()
    result = orch.run(
        sanitized_files={"a.py": code},
        languages={"a.py": "python"},
        static_findings=uncertain_finding,
        extra_claims=[{"agent": "external", "claim_id": "bad-loc", "file_path": "missing.py", "line_start": 1, "line_end": 1}],
    )
    assert result.disagreements
    assert result.needs_human_review is True


def test_agent_orchestrator_withholds_or_blocks_unredacted_secrets():
    secret_code = 'API_KEY = "ghp_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"\nprint("ok")\n'
    orch = AgentOrchestrator()

    # When allow_ai=True and ai_guard is absent, unredacted secrets raise ConflictError (fail closed).
    with pytest.raises(ConflictError):
        orch.run(sanitized_files={"cfg.py": secret_code}, allow_ai=True)

    # In local deterministic mode, raw secret lines are stripped before entering AgentContext.
    res = orch.run(sanitized_files={"cfg.py": secret_code}, allow_ai=False)
    assert res.notes
    for msg in res.message_log:
        assert "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" not in str(msg.payload)
