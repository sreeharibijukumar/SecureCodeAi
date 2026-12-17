"""Tests for Isolation Forest anomaly model, explainability, and edge cases."""

from __future__ import annotations

import numpy as np
import pytest

from app.services.anomaly import (
    FEATURE_NAMES,
    MODEL_VERSION,
    AnomalyDetector,
    analyze_sanitized_files,
    create_default_detector,
)


def test_normal_vs_suspicious_source_code_predictions() -> None:
    normal_code = (
        "def compute_total(prices: list[float]) -> float:\n"
        "    total = 0.0\n"
        "    for p in prices:\n"
        "        if p > 0:\n"
        "            total += p\n"
        "    return total\n"
    )
    suspicious_code = (
        "import subprocess, base64, socket, ctypes\n"
        'blob = "aGVsbG8td29ybGQtc3VwZXItbG9uZy1lbmNvZGVkLXBheWxvYWQtMTIzNDU2Nzg5MA=="\n'
        'blob2 = "xK9#mP2$vL8@qR5!zW3^nT7&yB4*cJ6"\n'
        "def exec_stage():\n"
        "    data = base64.b64decode(blob)\n"
        "    eval(compile(data, '<x>', 'exec'))\n"
        "    subprocess.Popen('sh -c id', shell=True)\n"
        "    socket.create_connection(('10.0.0.1', 4444))\n"
    )

    batch = analyze_sanitized_files(
        [
            ("clean.py", "python", normal_code),
            ("dropper.py", "python", suspicious_code),
        ]
    )
    assert batch.model_version == MODEL_VERSION
    assert batch.files_scored == 2
    by_path = {r.file_path: r for r in batch.reports}

    assert by_path["clean.py"].is_anomalous is False
    assert by_path["clean.py"].risk_classification == "normal"

    flagged = by_path["dropper.py"]
    assert flagged.is_anomalous is True
    assert flagged.anomaly_score > by_path["clean.py"].anomaly_score
    assert flagged.risk_classification in {"low", "medium", "high"}
    assert len(flagged.suspicious_indicators) >= 1
    assert len(flagged.evidence) >= 1
    assert "not prove malicious intent" in flagged.explanation.lower()


def test_deterministic_reproducible_predictions() -> None:
    d1 = create_default_detector(contamination=0.02, random_state=42)
    d2 = create_default_detector(contamination=0.02, random_state=42)
    sample = [("s.py", "python", "import os\nos.system('ls')\n")]

    r1 = analyze_sanitized_files(sample, detector=d1).reports[0]
    r2 = analyze_sanitized_files(sample, detector=d2).reports[0]
    assert r1.anomaly_score == r2.anomaly_score
    assert r1.raw_score == r2.raw_score
    assert r1.is_anomalous == r2.is_anomalous


def test_insufficient_training_data_handled_gracefully() -> None:
    detector = AnomalyDetector(min_training_samples=10)
    tiny_x = np.zeros((3, len(FEATURE_NAMES)), dtype=np.float64)
    detector.fit(tiny_x, validate=True, trusted=True)

    assert detector.is_fitted is False
    assert detector.fit_status == "insufficient_training_data"

    batch = analyze_sanitized_files([("a.py", "python", "x = 1\n")], detector=detector)
    assert batch.status == "insufficient_training_data"
    assert batch.reports[0].status == "insufficient_training_data"
    assert batch.reports[0].is_anomalous is False


def test_refuses_untrusted_training_data_or_nan() -> None:
    detector = AnomalyDetector()
    valid_x = np.zeros((12, len(FEATURE_NAMES)), dtype=np.float64)
    with pytest.raises(ValueError, match="untrusted"):
        detector.fit(valid_x, trusted=False)

    bad_x = valid_x.copy()
    bad_x[0, 0] = float("nan")
    with pytest.raises(ValueError, match="NaN|infinite"):
        detector.fit(bad_x, validate=True, trusted=True)
