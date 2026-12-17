"""Machine-learning anomaly detection package for SecureCodeAI."""

from app.services.anomaly.explain import AnomalyReport, explain_prediction
from app.services.anomaly.features import (
    FEATURE_NAMES,
    FeatureExtractionResult,
    extract_features,
    sanitize_feature_vector,
)
from app.services.anomaly.model import (
    MODEL_VERSION,
    AnomalyDetector,
    AnomalyPrediction,
    create_default_detector,
)
from app.services.anomaly.service import AnomalyBatchResult, analyze_sanitized_files

__all__ = [
    "AnomalyBatchResult",
    "AnomalyDetector",
    "AnomalyPrediction",
    "AnomalyReport",
    "FEATURE_NAMES",
    "FeatureExtractionResult",
    "MODEL_VERSION",
    "analyze_sanitized_files",
    "create_default_detector",
    "explain_prediction",
    "extract_features",
    "sanitize_feature_vector",
]
