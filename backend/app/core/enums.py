from enum import StrEnum


class Role(StrEnum):
    DEVELOPER = "developer"
    ADMIN = "admin"


class ScanStatus(StrEnum):
    """Scan lifecycle (master spec section 44, plus AWAITING_DECISION)."""

    CREATED = "CREATED"
    UPLOADING = "UPLOADING"
    CLASSIFYING = "CLASSIFYING"
    AWAITING_DECISION = "AWAITING_DECISION"
    SANITIZING = "SANITIZING"
    ANALYZING = "ANALYZING"
    CORRELATING = "CORRELATING"
    REPORTING = "REPORTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    PARTIAL = "PARTIAL"

TERMINAL_SCAN_STATES = {
    ScanStatus.COMPLETED,
    ScanStatus.FAILED,
    ScanStatus.CANCELLED,
    ScanStatus.PARTIAL,
}


class SourceType(StrEnum):
    SNIPPET = "snippet"
    FILES = "files"
    ZIP = "zip"
    GITHUB = "github"


class SensitiveAction(StrEnum):
    """What to do with sensitive configuration files."""

    ASK = "ask"
    EXCLUDE = "exclude"
    REDACT = "redact"


class DecisionAction(StrEnum):
    EXCLUDE = "exclude"
    REDACT = "redact"
    CANCEL = "cancel"


class AIMode(StrEnum):
    """Which AI provider(s) a scan may use. NONE = static analysis only."""

    AUTO = "auto"
    OLLAMA = "ollama"
    GROQ = "groq"
    FALLBACK = "fallback"
    NONE = "none"


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


SEVERITY_ORDER = [
    Severity.INFORMATIONAL,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]


class FindingStatus(StrEnum):
    OPEN = "Open"
    ACCEPTED = "Accepted"
    REJECTED = "Rejected"
    FIXED = "Fixed"
    VERIFICATION_FAILED = "Verification_Failed"


class DetectionSource(StrEnum):
    SAST = "SAST"
    AST = "AST"
    LLM = "LLM"
    HYBRID = "Hybrid"


class PatchStatus(StrEnum):
    PROPOSED = "proposed"
    REJECTED = "rejected"
    APPLIED = "applied"
    REVERTED = "reverted"


class VerificationResult(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    REGRESSION = "REGRESSION"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class ChatScope(StrEnum):
    FINDING = "finding"
    FILES = "files"
    PROJECT = "project"