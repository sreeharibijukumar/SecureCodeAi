"""Explainability layer translating Isolation Forest scores into human-readable evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.services.anomaly.features import FEATURE_NAMES, FeatureExtractionResult
from app.services.anomaly.model import AnomalyDetector, AnomalyPrediction

_DISCLAIMER = (
    "Anomaly detection identifies statistically unusual code patterns relative to a benign "
    "baseline and does not prove malicious intent or confirm an exploitable vulnerability. "
    "Human security review is required."
)

_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "byte_length": "Unusually large file size compared to baseline modules",
    "line_count": "Elevated line count compared to baseline modules",
    "avg_line_length": "Elevated average characters per line (possible dense or minified code)",
    "max_line_length": "Contains very long single line(s) (common in obfuscated or packed payloads)",
    "blank_line_ratio": "Unusual whitespace/blank-line density",
    "comment_line_ratio": "Unusual comment density relative to baseline",
    "function_count": "High function/method count in a single module",
    "class_count": "High class count in a single module",
    "max_nesting_depth": "Deeply nested control-flow blocks",
    "branch_count": "High number of conditional/loop branches",
    "cyclomatic_complexity_est": "Elevated estimated cyclomatic complexity",
    "ast_parse_failed": "Source failed structural AST/delimiter parsing",
    "suspicious_import_count": "Imports system, process, serialization, or network modules",
    "dynamic_exec_count": "Uses dynamic execution or reflection primitives (e.g. eval/exec/__import__)",
    "network_io_count": "Performs outbound network or socket operations",
    "filesystem_proc_count": "Performs process spawning or sensitive filesystem operations",
    "obfuscation_indicator_count": "Contains decoding, hex-escape, or obfuscation-style transforms",
    "file_entropy": "High overall character entropy across the file",
    "max_string_entropy": "Contains high-entropy string literal(s) (e.g. encoded blobs or tokens)",
    "mean_string_entropy": "Elevated average entropy across string literals",
    "high_entropy_literal_count": "Multiple high-entropy string literals detected",
    "non_ascii_ratio": "Contains elevated proportion of non-ASCII characters",
}

_SECURITY_WEIGHTS: dict[str, float] = {
    "dynamic_exec_count": 2.5,
    "obfuscation_indicator_count": 2.4,
    "ast_parse_failed": 2.2,
    "suspicious_import_count": 1.8,
    "filesystem_proc_count": 1.8,
    "network_io_count": 1.6,
    "max_string_entropy": 1.5,
    "high_entropy_literal_count": 1.7,
    "max_line_length": 1.5,
    "max_nesting_depth": 1.3,
    "non_ascii_ratio": 1.6,
}

# Features where only values significantly ABOVE baseline represent suspiciousness.
_UPWARD_ONLY_FEATURES: frozenset[str] = frozenset(
    {
        "byte_length",
        "line_count",
        "max_line_length",
        "avg_line_length",
        "max_nesting_depth",
        "branch_count",
        "cyclomatic_complexity_est",
        "ast_parse_failed",
        "suspicious_import_count",
        "dynamic_exec_count",
        "network_io_count",
        "filesystem_proc_count",
        "obfuscation_indicator_count",
        "file_entropy",
        "max_string_entropy",
        "mean_string_entropy",
        "high_entropy_literal_count",
        "non_ascii_ratio",
    }
)


@dataclass(slots=True)
class AnomalyReport:
    """Complete structured output for one file's anomaly evaluation."""

    file_path: str
    anomaly_score: float
    raw_score: float
    is_anomalous: bool
    risk_classification: str
    model_version: str
    suspicious_indicators: list[dict[str, Any]] = field(default_factory=list)
    explanation: str = ""
    explanation_details: dict[str, str] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    status: str = "completed"
    disclaimer: str = _DISCLAIMER

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "anomaly_score": self.anomaly_score,
            "raw_score": self.raw_score,
            "is_anomalous": self.is_anomalous,
            "risk_classification": self.risk_classification,
            "model_version": self.model_version,
            "suspicious_indicators": self.suspicious_indicators,
            "explanation": self.explanation,
            "explanation_details": self.explanation_details,
            "evidence": self.evidence,
            "status": self.status,
            "disclaimer": self.disclaimer,
        }


def explain_prediction(
    extraction: FeatureExtractionResult,
    prediction: AnomalyPrediction,
    detector: AnomalyDetector,
) -> AnomalyReport:
    """Compute top contributing deviations and assemble an interpretable anomaly report."""
    if prediction.status != "completed" or detector.baseline_stats is None:
        return AnomalyReport(
            file_path=extraction.file_path,
            anomaly_score=prediction.anomaly_score,
            raw_score=prediction.raw_score,
            is_anomalous=False,
            risk_classification=prediction.risk_classification,
            model_version=prediction.model_version,
            suspicious_indicators=[],
            explanation=(
                "Anomaly scoring could not run because the model does not have sufficient "
                "validated baseline training data."
            ),
            explanation_details={
                "what": "Anomaly model unavailable due to insufficient training baseline.",
                "why": "The detector requires validated baseline samples before scoring.",
                "where": extraction.file_path,
                "risk": "No anomaly risk score was assigned.",
                "fix": "Ensure the baseline dataset has at least the minimum sample count.",
            },
            evidence=extraction.evidence,
            status=prediction.status,
        )

    stats = detector.baseline_stats
    contributions: list[dict[str, Any]] = []

    for idx, name in enumerate(FEATURE_NAMES):
        val = float(extraction.vector[idx])
        mean = float(stats.means[idx])
        std = float(stats.stds[idx])
        median = float(stats.medians[idx])
        iqr = float(stats.iqrs[idx])

        diff = val - mean
        if name in _UPWARD_ONLY_FEATURES and diff <= 0:
            continue

        z_like = abs(val - median) / max(iqr, std, 0.25)
        if z_like < 1.25:
            continue

        weight = _SECURITY_WEIGHTS.get(name, 1.0)
        weighted = round(z_like * weight, 4)
        contributions.append(
            {
                "feature": name,
                "value": round(val, 4),
                "baseline_mean": round(mean, 4),
                "contribution_score": weighted,
                "description": _FEATURE_DESCRIPTIONS.get(name, name),
            }
        )

    contributions.sort(key=lambda item: (-item["contribution_score"], item["feature"]))
    top_indicators = contributions[:5]

    if prediction.is_anomalous:
        if top_indicators:
            reasons = "; ".join(
                f"{item['description']} ({item['feature']}={item['value']} vs baseline {item['baseline_mean']})"
                for item in top_indicators[:3]
            )
            prose = (
                f"Flagged '{extraction.file_path}' as a {prediction.risk_classification}-risk anomaly "
                f"(score={prediction.anomaly_score:.2f}, model={prediction.model_version}). "
                f"Strongest unusual indicators: {reasons}. {_DISCLAIMER}"
            )
        else:
            prose = (
                f"Flagged '{extraction.file_path}' as a {prediction.risk_classification}-risk structural "
                f"outlier (score={prediction.anomaly_score:.2f}, model={prediction.model_version}). "
                f"{_DISCLAIMER}"
            )
    else:
        prose = (
            f"'{extraction.file_path}' falls within normal baseline code characteristics "
            f"(score={prediction.anomaly_score:.2f}, model={prediction.model_version})."
        )

    what_text = (
        f"ML anomaly model ({prediction.model_version}) detected unusual code characteristics "
        f"(risk={prediction.risk_classification}, score={prediction.anomaly_score:.2f})."
        if prediction.is_anomalous
        else "No significant structural or API anomalies detected relative to baseline."
    )
    why_text = (
        "; ".join(item["description"] for item in top_indicators[:3])
        if top_indicators
        else "Feature profile aligns closely with standard baseline code."
    )
    lines = sorted({ev["line_start"] for ev in extraction.evidence if isinstance(ev.get("line_start"), int)})
    where_text = (
        f"{extraction.file_path} (lines {', '.join(str(ln) for ln in lines[:6])})"
        if lines
        else extraction.file_path
    )
    risk_text = (
        "Elevated statistical deviation may indicate obfuscation, unsafe dynamic execution, or "
        "unusual system/network behavior. Requires manual review; not proof of malice."
        if prediction.is_anomalous
        else "Low statistical deviation from benign baseline."
    )
    fix_text = (
        "Review the referenced lines for unnecessary dynamic execution (eval/exec), "
        "opaque encoded literals, or unvalidated system/network calls."
    )

    return AnomalyReport(
        file_path=extraction.file_path,
        anomaly_score=prediction.anomaly_score,
        raw_score=prediction.raw_score,
        is_anomalous=prediction.is_anomalous,
        risk_classification=prediction.risk_classification,
        model_version=prediction.model_version,
        suspicious_indicators=top_indicators,
        explanation=prose,
        explanation_details={
            "what": what_text,
            "why": why_text,
            "where": where_text,
            "risk": risk_text,
            "fix": fix_text,
        },
        evidence=extraction.evidence,
        status=prediction.status,
    )
