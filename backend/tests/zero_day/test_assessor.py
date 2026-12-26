"""Tests for evidence-based Zero-Day Assessment across all 5 classifications."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.enums import DetectionSource
from app.services.detection import SourceFile, correlate, run_detection
from app.services.zero_day import ZeroDayAssessment, ZeroDayClassification, assess_file, assess_scan


def test_never_allows_confirmed_zero_day_claim():
    with pytest.raises(ValidationError):
        ZeroDayAssessment(
            file_path="a.py",
            classification=ZeroDayClassification.POTENTIAL_ZERO_DAY_CANDIDATE,
            confidence=0.8,
            is_confirmed_zero_day=True,
            explanation="test",
        )


def test_classification_known_vulnerability():
    code = """
import sqlite3
def find_user(user_id):
    cur = sqlite3.connect("x.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
"""
    src = SourceFile("dao.py", "python", code)
    det = run_detection([src], use_semgrep=False)
    corr = correlate(det.findings, {"dao.py": code})

    res = assess_file(
        file_path="dao.py",
        language="python",
        sanitized_text=code,
        findings=corr,
    )
    assert res.classification == ZeroDayClassification.KNOWN_VULNERABILITY
    assert res.is_confirmed_zero_day is False
    assert res.source_locations
    assert res.recommended_steps


def test_classification_potential_zero_day_candidate():
    # Novel reflection/dynamic execution flow with no standard CWE signature match + Gouri-style AnomalyReport
    code = """
def dispatch_plugin(user_action, payload):
    fn = getattr(__builtins__, user_action)
    return eval(payload)
"""
    anomaly_report = {
        "file_path": "plugin.py",
        "anomaly_score": 0.86,
        "raw_score": -0.22,
        "is_anomalous": True,
        "risk_classification": "high",
        "model_version": "iforest-v1",
        "suspicious_indicators": [
            {"feature": "dynamic_exec_count", "value": 2.0, "baseline_mean": 0.05, "contribution_score": 4.5}
        ],
        "evidence": [{"file": "plugin.py", "line_start": 3, "line_end": 4, "indicator": "dynamic_execution"}],
        "status": "completed",
    }
    res = assess_file(
        file_path="plugin.py",
        language="python",
        sanitized_text=code,
        findings=[],
        anomaly_report=anomaly_report,
    )
    assert res.classification == ZeroDayClassification.POTENTIAL_ZERO_DAY_CANDIDATE
    assert res.is_confirmed_zero_day is False
    assert res.requires_human_review is True
    assert 0.5 <= res.confidence < 0.9
    assert "never a confirmed zero-day" in res.disclaimer.lower()
    assert res.source_locations


def test_classification_suspicious_anomaly():
    anomaly_report = {
        "file_path": "packed.js",
        "anomaly_score": 0.55,
        "is_anomalous": True,
        "risk_classification": "medium",
        "suspicious_indicators": [{"feature": "max_line_length", "value": 900}],
        "evidence": [{"file": "packed.js", "line_start": 1, "line_end": 1, "indicator": "long_line"}],
        "status": "completed",
    }
    res = assess_file(
        file_path="packed.js",
        language="javascript",
        sanitized_text="const x = 1;\n",
        findings=[],
        anomaly_report=anomaly_report,
    )
    assert res.classification == ZeroDayClassification.SUSPICIOUS_ANOMALY
    assert res.is_confirmed_zero_day is False
    assert res.requires_human_review is True


def test_classification_human_review_required():
    uncertain = [
        {
            "file_path": "views.py",
            "vuln_type": "xss",
            "line_start": 3,
            "line_end": 3,
            "confidence": 0.52,
            "detection_source": DetectionSource.LLM.value,
            "needs_review": True,
            "sources": ["llm:ollama"],
            "rule_ids": ["AI-OLLAMA-XSS"],
            "evidence": [],
        }
    ]
    res = assess_file(
        file_path="views.py",
        language="python",
        sanitized_text="def f():\n    return 'ok'\n",
        findings=uncertain,
    )
    assert res.classification == ZeroDayClassification.HUMAN_REVIEW_REQUIRED
    assert res.requires_human_review is True
    assert res.is_confirmed_zero_day is False


def test_classification_insufficient_evidence():
    res = assess_file(
        file_path="clean.py",
        language="python",
        sanitized_text="def add(a, b):\n    return a + b\n",
        findings=[],
        anomaly_report={"file_path": "clean.py", "is_anomalous": False, "anomaly_score": 0.1, "status": "completed"},
    )
    assert res.classification == ZeroDayClassification.INSUFFICIENT_EVIDENCE
    assert res.requires_human_review is False
    assert res.is_confirmed_zero_day is False


def test_assess_scan_aggregates_multiple_files():
    results = assess_scan(
        sanitized_files={"a.py": "def ok():\n    return 1\n", "b.py": "def bad(x):\n    return eval(x)\n"},
        languages={"a.py": "python", "b.py": "python"},
        anomaly_reports=[
            {"file_path": "b.py", "is_anomalous": True, "anomaly_score": 0.85, "risk_classification": "high", "status": "completed"}
        ],
    )
    by_file = {r.file_path: r for r in results}
    assert by_file["a.py"].classification == ZeroDayClassification.INSUFFICIENT_EVIDENCE
    assert by_file["b.py"].classification == ZeroDayClassification.POTENTIAL_ZERO_DAY_CANDIDATE
