"""Static vulnerability detection package for SecureCodeAI."""

from app.services.detection.correlation import CorrelatedFinding, correlate
from app.services.detection.engine import run_detection
from app.services.detection.standards import CATALOG, VulnClass, get_standards_mapping, normalize_vuln_type
from app.services.detection.types import DetectionResult, RawFinding, SourceFile

__all__ = [
    "CATALOG",
    "CorrelatedFinding",
    "DetectionResult",
    "RawFinding",
    "SourceFile",
    "VulnClass",
    "correlate",
    "get_standards_mapping",
    "normalize_vuln_type",
    "run_detection",
]
