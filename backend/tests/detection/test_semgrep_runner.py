"""Tests for optional Semgrep runner and JSON parsing."""

from __future__ import annotations

from pathlib import Path

from app.services.detection import semgrep_runner


def test_parse_semgrep_json_maps_cwe_and_paths(tmp_path: Path):
    target = tmp_path / "app.py"
    payload = {
        "results": [
            {
                "check_id": "python.lang.security.audit.formatted-sql-query",
                "path": str(target),
                "start": {"line": 12},
                "end": {"line": 12},
                "extra": {
                    "message": "Possible SQL injection",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-89: SQL Injection"]},
                },
            },
            {
                "check_id": "unrelated.style.rule",
                "path": str(target),
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "Style only", "metadata": {}},
            },
        ]
    }
    findings = semgrep_runner.parse_semgrep_json(payload, tmp_path)
    assert len(findings) == 1
    assert findings[0].vuln_type == "sql_injection"
    assert findings[0].file_path == "app.py"
    assert findings[0].line_start == 12
    assert findings[0].source == "semgrep"


def test_run_semgrep_handles_missing_binary_gracefully(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(semgrep_runner, "is_semgrep_available", lambda: False)
    findings, ran, notes = semgrep_runner.run_semgrep(tmp_path, enabled=True)
    assert findings == []
    assert ran is False
    assert notes
