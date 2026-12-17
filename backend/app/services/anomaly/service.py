"""High-level anomaly analysis service operating strictly on sanitized code."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from app.services.anomaly.explain import AnomalyReport, explain_prediction
from app.services.anomaly.features import extract_features
from app.services.anomaly.model import MODEL_VERSION, AnomalyDetector, create_default_detector


@dataclass(slots=True)
class AnomalyBatchResult:
    """Aggregate anomaly detection results across all sanitized source files of a scan."""

    model_version: str
    files_scored: int
    anomalies_detected: int
    risk_counts: dict[str, int] = field(default_factory=dict)
    reports: list[AnomalyReport] = field(default_factory=list)
    status: str = "completed"

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "files_scored": self.files_scored,
            "anomalies_detected": self.anomalies_detected,
            "risk_counts": self.risk_counts,
            "status": self.status,
            "flagged_files": [
                {
                    "file_path": r.file_path,
                    "anomaly_score": r.anomaly_score,
                    "risk_classification": r.risk_classification,
                    "top_indicators": [i["feature"] for i in r.suspicious_indicators[:3]],
                    "explanation": r.explanation,
                }
                for r in self.reports
                if r.is_anomalous
            ],
            "file_scores": {
                r.file_path: {
                    "anomaly_score": r.anomaly_score,
                    "risk_classification": r.risk_classification,
                    "is_anomalous": r.is_anomalous,
                }
                for r in self.reports
            },
        }


def analyze_sanitized_files(
    files: list[tuple[str, str | None, str]],
    *,
    detector: AnomalyDetector | None = None,
) -> AnomalyBatchResult:
    """Run feature extraction, Isolation Forest scoring, and explanation on sanitized files.

    Args:
        files: Sequence of ``(rel_path, language, sanitized_source_text)`` tuples.
        detector: Optional custom ``AnomalyDetector`` (defaults to reproducible baseline model).
    """
    model = detector if detector is not None else create_default_detector()
    reports: list[AnomalyReport] = []
    risk_counts: Counter[str] = Counter()
    anomalies_detected = 0

    for rel_path, language, sanitized_text in files:
        extraction = extract_features(sanitized_text, file_path=rel_path, language=language)
        if extraction.status == "empty":
            report = AnomalyReport(
                file_path=rel_path,
                anomaly_score=0.0,
                raw_score=0.0,
                is_anomalous=False,
                risk_classification="normal",
                model_version=model.model_version,
                explanation="Empty file skipped for anomaly scoring.",
                explanation_details={
                    "what": "Empty file.",
                    "why": "No tokens present to score.",
                    "where": rel_path,
                    "risk": "None.",
                    "fix": "No action needed.",
                },
                evidence=[],
                status="skipped",
            )
            reports.append(report)
            continue

        prediction = model.score_vector(extraction.vector)
        report = explain_prediction(extraction, prediction, model)
        reports.append(report)
        risk_counts[report.risk_classification] += 1
        if report.is_anomalous:
            anomalies_detected += 1

    batch_status = "completed"
    if not model.is_fitted:
        batch_status = "insufficient_training_data"

    return AnomalyBatchResult(
        model_version=model.model_version if model else MODEL_VERSION,
        files_scored=sum(1 for r in reports if r.status != "skipped"),
        anomalies_detected=anomalies_detected,
        risk_counts=dict(risk_counts),
        reports=reports,
        status=batch_status,
    )
