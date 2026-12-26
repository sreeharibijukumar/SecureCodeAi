"""Tests for AI JSON parsing utilities and strict output validation."""

from __future__ import annotations

import pytest

from app.core.exceptions import ProviderError
from app.services.ai.json_utils import parse_json_object, safe_parse_json
from app.services.ai.validator import validate_ai_findings, validate_ai_verdicts, validate_explanation


def test_parse_json_object_handles_plain_fenced_and_think_tags():
    assert parse_json_object('{"a": 1}') == {"a": 1}
    assert parse_json_object('```json\n{"a": 2}\n```') == {"a": 2}
    assert parse_json_object('<think>reasoning</think> Here is output: {"a": 3} thanks') == {"a": 3}


@pytest.mark.parametrize("bad", ["", "not json at all", "[1, 2, 3]", "{broken"])
def test_parse_json_object_rejects_malformed_or_non_object(bad):
    with pytest.raises(ProviderError):
        parse_json_object(bad)
    assert safe_parse_json(bad) is None


def test_validate_ai_findings_rejects_invalid_entries():
    payload = {
        "findings": [
            # valid
            {
                "file_path": "app.py",
                "vulnerability_type": "CWE-89",
                "line_start": 3,
                "line_end": 4,
                "severity": "High",
                "confidence": 0.85,
                "message": "SQL injection",
            },
            # invalid file path
            {
                "file_path": "other.py",
                "vulnerability_type": "sql_injection",
                "line_start": 1,
                "line_end": 1,
            },
            # out-of-bounds line number
            {
                "file_path": "app.py",
                "vulnerability_type": "xss",
                "line_start": 99,
                "line_end": 100,
            },
            # inverted range
            {
                "file_path": "app.py",
                "vulnerability_type": "xss",
                "line_start": 5,
                "line_end": 2,
            },
            # unsupported vulnerability type
            {
                "file_path": "app.py",
                "vulnerability_type": "made_up_vuln",
                "line_start": 1,
                "line_end": 1,
            },
        ]
    }
    valid = validate_ai_findings(payload, allowed_file_path="app.py", max_lines=10, provider_name="ollama")
    assert len(valid) == 1
    assert valid[0].vuln_type == "sql_injection"
    assert valid[0].source == "llm:ollama"


def test_validate_ai_verdicts_and_explanation():
    verdicts_payload = {
        "verdicts": [
            {
                "file_path": "app.py",
                "vulnerability_type": "xss",
                "line_start": 2,
                "line_end": 2,
                "verdict": "false_positive",
                "suggested_severity": "Low",
                "reason": "escaped",
            },
            {
                "file_path": "app.py",
                "vulnerability_type": "xss",
                "line_start": 2,
                "line_end": 2,
                "verdict": "invalid_verdict",
            },
        ]
    }
    verdicts = validate_ai_verdicts(verdicts_payload, allowed_file_path="app.py", max_lines=10)
    assert len(verdicts) == 1
    assert verdicts[0]["verdict"] == "false_positive"

    assert validate_explanation({"what": "w", "why": "y", "where": "a.py:1", "risk": "r", "fix": "f"}) is not None
    assert validate_explanation({"what": "w", "why": ""}) is None
