"""Outbound privacy guard ensuring raw secrets never reach external AI providers."""

from __future__ import annotations

import logging

from app.core.config import settings
from app.core.exceptions import ConflictError
from app.services.ingestion.redactor import redact_content
from app.services.ingestion.secret_detector import detect_secrets
from app.services.ingestion.workspace import Workspace

logger = logging.getLogger(__name__)


def sanitize_outbound(text: str, *, context: str = "ai_payload", strict: bool = False) -> str:
    """Verify and re-redact text before any external AI provider sees it.

    Args:
        text: Candidate text destined for an AI prompt or payload.
        context: Non-secret label used only for diagnostic logging.
        strict: When True, raise ``ConflictError`` if high-confidence secrets are
            still present instead of silently re-redacting.
    """
    if not text:
        return text

    matches = detect_secrets(text)
    if not matches:
        return text

    high_conf = [m for m in matches if m.confidence >= 0.80]
    if strict and high_conf:
        logger.warning(
            "Blocked outbound AI payload context=%s due to %d unredacted secret(s)",
            context,
            len(high_conf),
        )
        raise ConflictError("Outbound AI payload blocked: unredacted sensitive credentials detected.")

    redacted = redact_content(text, matches=matches)
    logger.info(
        "Outbound AI guard redacted %d secret(s) in context=%s",
        redacted.redaction_count,
        context,
    )
    return redacted.sanitized_text


def assert_safe_for_ai(text: str, *, context: str = "ai_payload") -> None:
    """Raise ``ConflictError`` if ``text`` still contains high-confidence unredacted secrets."""
    matches = [m for m in detect_secrets(text) if m.confidence >= 0.80]
    if matches:
        logger.warning("AI safety check failed for context=%s matches=%d", context, len(matches))
        raise ConflictError("Payload failed outbound privacy check.")


def prepare_ai_payload(
    workspace: Workspace,
    rel_path: str,
    *,
    max_chars: int | None = None,
) -> str:
    """Read ONLY from the workspace's sanitized directory and enforce outbound guard."""
    sanitized = workspace.read_sanitized(rel_path)
    guarded = sanitize_outbound(sanitized, context=rel_path)
    limit = max_chars if max_chars is not None else settings.ai_max_chars_per_file
    if limit > 0 and len(guarded) > limit:
        return guarded[:limit]
    return guarded
