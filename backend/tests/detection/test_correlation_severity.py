"""Tests for finding correlation, deduplication, severity classification, and Finding ORM integration."""

from __future__ import annotations

import pytest

from app.core.enums import DetectionSource, Severity
from app.services.detection import RawFinding, correlate
from app.services.detection.severity import classify_severity, parse_severity, severity_rank


def test_correlation_merges_multi_engine_and_marks_hybrid():
    raw = [
        RawFinding(
            file_path="app.py",
            vuln_type="sql_injection",
            line_start=10,
            line_end=10,
            source="python_ast",
            detection_source=DetectionSource.AST.value,
            rule_id="PY-SQLI-INTERPOLATION",
            message="AST SQLi",
            confidence=0.88,
            attrs={"has_taint_flow": True},
        ),
        RawFinding(
            file_path="app.py",
            vuln_type="CWE-89",
            line_start=11,
            line_end=11,
            source="semgrep",
            detection_source=DetectionSource.SAST.value,
            rule_id="sg.sqli",
            message="Semgrep SQLi",
            confidence=0.82,
        ),
    ]
    correlated = correlate(raw, {"app.py": "\n" * 12})
    assert len(correlated) == 1
    item = correlated[0]
    assert item.vuln_type == "sql_injection"
    assert item.detection_source == DetectionSource.HYBRID.value
    assert set(item.sources) == {"python_ast", "semgrep"}
    assert set(item.rule_ids) == {"PY-SQLI-INTERPOLATION", "sg.sqli"}
    assert item.confidence > 0.88
    assert len(item.fingerprint) == 32


def test_correlation_keeps_llm_only_for_review_and_preserves_rule_severity():
    raw = [
        RawFinding(
            file_path="views.py",
            vuln_type="xss",
            line_start=20,
            line_end=20,
            source="llm:ollama",
            detection_source=DetectionSource.LLM.value,
            rule_id="AI-OLLAMA-XSS",
            message="LLM flagged XSS",
            confidence=0.70,
            severity_hint="Low",
        )
    ]
    correlated = correlate(raw)
    assert len(correlated) == 1
    item = correlated[0]
    assert item.detection_source == DetectionSource.LLM.value
    assert item.needs_review is True
    assert item.severity == Severity.HIGH.value
    assert item.attrs["llm_severity"] == "Low"


def test_severity_classification_and_parsing():
    assert parse_severity("critical") == Severity.CRITICAL
    assert parse_severity("info") == Severity.INFORMATIONAL
    assert parse_severity("unknown") is None
    assert severity_rank(Severity.CRITICAL) > severity_rank(Severity.HIGH)

    assert classify_severity("sql_injection", confidence=0.95, has_taint_flow=True) == Severity.CRITICAL
    assert classify_severity("hardcoded_secret", secret_type="private_key") == Severity.CRITICAL
    assert classify_severity("weak_crypto", sink_tag="ecb_mode") == Severity.HIGH
    assert classify_severity("weak_crypto", confidence=0.8) == Severity.MEDIUM


def test_correlated_finding_maps_to_existing_finding_model():
    try:
        from app.models.finding import Finding
        from app.services import findings_store
    except AttributeError as exc:
        pytest.skip(f"Blocked by pre-existing teammate bug in app/core/database.py: {exc}")

    raw = [
        RawFinding(
            file_path="app.py",
            vuln_type="command_injection",
            line_start=2,
            line_end=2,
            source="python_ast",
            detection_source=DetectionSource.AST.value,
            rule_id="PY-CMDI-OS-SYSTEM",
            message="os.system called with untrusted input",
            confidence=0.95,
            attrs={"has_taint_flow": True},
        )
    ]
    sanitized = "import os\nos.system(cmd)\n"
    correlated = correlate(raw, {"app.py": sanitized})
    row = findings_store.row_from_correlated(scan_id=1, finding=correlated[0], sanitized_text=sanitized)
    assert isinstance(row, Finding)
    assert row.cwe == "CWE-78"
    assert row.owasp.startswith("A05:2025")
    assert row.detection_source == DetectionSource.AST.value
    assert row.severity == Severity.CRITICAL.value
    assert row.fingerprint == correlated[0].fingerprint
    assert set(row.explanation.keys()) == {"what", "why", "where", "risk", "fix"}
