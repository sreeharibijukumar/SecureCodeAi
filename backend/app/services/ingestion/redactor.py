"""Line-preserving secret redactor for source code and configuration files."""

from __future__ import annotations

from collections import Counter

from app.services.ingestion.secret_detector import detect_secrets
from app.services.ingestion.types import RedactionResult, SecretMatch


def _line_preserving_replacement(original_span: str, placeholder: str) -> str:
    """Replace ``original_span`` with ``placeholder`` while preserving newline count."""
    newline_count = original_span.count("\n")
    if newline_count == 0:
        return placeholder
    return placeholder + ("\n" * newline_count)


def redact_content(text: str, matches: list[SecretMatch] | None = None) -> RedactionResult:
    """Redact detected secrets in ``text`` while preserving line numbers and syntax.

    Returns sanitized text along with non-secret counts, types, and line locations.
    """
    if not text:
        return RedactionResult(sanitized_text=text, redaction_count=0)

    detected = matches if matches is not None else detect_secrets(text)
    if not detected:
        return RedactionResult(sanitized_text=text, redaction_count=0)

    # Sort and deduplicate any overlapping spans defensively
    ordered = sorted(detected, key=lambda m: (m.start_offset, -(m.end_offset - m.start_offset)))
    non_overlapping: list[SecretMatch] = []
    last_end = 0
    for item in ordered:
        if item.start_offset < last_end:
            continue
        non_overlapping.append(item)
        last_end = item.end_offset

    pieces: list[str] = []
    cursor = 0
    type_counts: Counter[str] = Counter()
    locations: list[dict[str, object]] = []
    requires_review = False

    for match in non_overlapping:
        pieces.append(text[cursor : match.start_offset])
        span_text = text[match.start_offset : match.end_offset]
        pieces.append(_line_preserving_replacement(span_text, match.placeholder))
        cursor = match.end_offset

        type_counts[match.secret_type] += 1
        locations.append(match.to_public_dict())
        if match.confidence < 0.8 or match.secret_type in {"private_key", "cloud_credential", "database_credential"}:
            requires_review = True

    pieces.append(text[cursor:])
    sanitized = "".join(pieces)

    return RedactionResult(
        sanitized_text=sanitized,
        redaction_count=len(non_overlapping),
        redaction_types=dict(type_counts),
        locations=locations,
        requires_human_review=requires_review,
    )
