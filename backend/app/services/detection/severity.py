"""Deterministic severity classification and parsing helpers.

Severity is always computed from fixed rules; AI-suggested severities are stored
separately on ``Finding.ai_suggested_severity`` and never overwrite rule output.
"""

from __future__ import annotations

from app.core.enums import SEVERITY_ORDER, Severity
from app.services.detection.standards import CATALOG, normalize_vuln_type

_SEVERITY_RANK: dict[Severity, int] = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

_SEVERITY_ALIASES: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFORMATIONAL,
    "info": Severity.INFORMATIONAL,
}


def parse_severity(value: str | None) -> Severity | None:
    """Parse a free-form severity string into a canonical ``Severity`` enum."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    return _SEVERITY_ALIASES.get(cleaned)


def severity_rank(value: Severity | str) -> int:
    """Return numeric ordering rank (higher means more severe)."""
    if isinstance(value, Severity):
        return _SEVERITY_RANK[value]
    parsed = parse_severity(value)
    return _SEVERITY_RANK[parsed] if parsed is not None else 0


def max_severity(values: list[Severity | str]) -> Severity:
    """Return the highest severity from a sequence."""
    best = Severity.INFORMATIONAL
    for val in values:
        parsed = val if isinstance(val, Severity) else parse_severity(val)
        if parsed is not None and _SEVERITY_RANK[parsed] > _SEVERITY_RANK[best]:
            best = parsed
    return best


def classify_severity(
    vuln_type: str,
    *,
    confidence: float = 0.7,
    has_taint_flow: bool = False,
    sink_tag: str | None = None,
    secret_type: str | None = None,
) -> Severity:
    """Compute a deterministic severity for a vulnerability finding."""
    normalized = normalize_vuln_type(vuln_type)
    if normalized is None:
        return Severity.LOW

    base = CATALOG[normalized].default_severity
    rank = _SEVERITY_RANK[base]

    if normalized == "sql_injection" and has_taint_flow and confidence >= 0.85:
        rank = max(rank, _SEVERITY_RANK[Severity.CRITICAL])
    elif normalized == "hardcoded_secret" and secret_type in {
        "private_key",
        "aws_secret",
        "cloud_credential",
        "database_credential",
    }:
        rank = max(rank, _SEVERITY_RANK[Severity.CRITICAL])
    elif normalized == "weak_crypto" and sink_tag in {"password_hash", "ecb_mode"}:
        rank = max(rank, _SEVERITY_RANK[Severity.HIGH])
    elif normalized == "path_traversal" and sink_tag == "file_write" and has_taint_flow:
        rank = max(rank, _SEVERITY_RANK[Severity.CRITICAL])
    elif normalized == "xss" and sink_tag == "dom_exec":
        rank = max(rank, _SEVERITY_RANK[Severity.HIGH])

    # Lower-confidence pattern-only hits step down at most one band for weak crypto / low certainty.
    if confidence < 0.45 and not has_taint_flow and rank > _SEVERITY_RANK[Severity.LOW]:
        rank -= 1

    return SEVERITY_ORDER[min(rank, len(SEVERITY_ORDER) - 1)]
