"""Tests for deterministic anomaly feature extraction and missing/malformed input handling."""

from __future__ import annotations

import math

from app.services.anomaly.features import (
    FEATURE_NAMES,
    extract_features,
    sanitize_feature_vector,
)


def test_feature_extraction_deterministic_and_complete() -> None:
    code = (
        "import subprocess\n"
        "def run(cmd):\n"
        "    if cmd:\n"
        "        return eval(cmd)\n"
        "    return None\n"
    )
    first = extract_features(code, file_path="worker.py", language="python")
    second = extract_features(code, file_path="worker.py", language="python")

    assert first.vector == second.vector
    assert len(first.vector) == len(FEATURE_NAMES)
    assert first.features["suspicious_import_count"] == 1.0
    assert first.features["dynamic_exec_count"] == 1.0
    assert first.features["function_count"] == 1.0
    assert first.features["branch_count"] >= 1.0
    assert any(ev["indicator"] == "dynamic_execution" for ev in first.evidence)


def test_missing_and_non_finite_feature_handling() -> None:
    vec = sanitize_feature_vector({"line_count": 10, "file_entropy": float("nan"), "branch_count": None})
    assert len(vec) == len(FEATURE_NAMES)
    assert all(math.isfinite(v) for v in vec)
    assert vec[FEATURE_NAMES.index("line_count")] == 10.0
    assert vec[FEATURE_NAMES.index("file_entropy")] == 0.0
    assert vec[FEATURE_NAMES.index("branch_count")] == 0.0


def test_empty_and_malformed_python_handled_safely() -> None:
    empty_res = extract_features("", file_path="empty.py", language="python")
    assert empty_res.status == "empty"
    assert all(v == 0.0 for v in empty_res.vector)

    malformed = extract_features("def broken(:\n    eval('1+1')\n", file_path="bad.py", language="python")
    assert malformed.status == "malformed"
    assert malformed.features["ast_parse_failed"] == 1.0
    assert len(malformed.vector) == len(FEATURE_NAMES)
