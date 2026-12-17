"""Privacy gateway orchestrating classification, secret redaction, and workspace isolation."""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any

from app.core.enums import SensitiveAction
from app.services.ingestion.file_classifier import classify_file
from app.services.ingestion.redactor import redact_content
from app.services.ingestion.types import (
    IntakeFile,
    IntakeResult,
    PrivacyGatewayResult,
    ProcessedFileRecord,
)
from app.services.ingestion.workspace import Workspace

logger = logging.getLogger(__name__)


def _truncate_reason(reason: str | None) -> str | None:
    if not reason:
        return None
    return reason[:255]


def _persist_sanitized_file(
    intake_file: IntakeFile,
    *,
    text: str,
    workspace: Workspace,
    category: str,
) -> ProcessedFileRecord:
    redaction = redact_content(text)
    workspace.save_original(intake_file.path, text)
    workspace.save_sanitized(intake_file.path, redaction.sanitized_text)

    status = "redacted" if redaction.redaction_count > 0 else "analyzed"
    reason = intake_file.rejection_reason
    if redaction.redaction_count > 0 and not reason:
        reason = f"Redacted {redaction.redaction_count} sensitive token(s)"

    return ProcessedFileRecord(
        path=intake_file.path,
        language=intake_file.language,
        category=category,
        size=intake_file.size,
        sha256=intake_file.sha256,
        file_id=intake_file.file_id,
        status=status,
        redaction_count=redaction.redaction_count,
        redaction_types=redaction.redaction_types,
        locations=redaction.locations,
        requires_human_review=redaction.requires_human_review or (category == "sensitive_config"),
        reason=_truncate_reason(reason),
    )


def redact_pending_file(
    *,
    path: str,
    language: str | None,
    category: str,
    size: int,
    sha256: str,
    file_id: str,
    workspace: Workspace,
) -> ProcessedFileRecord:
    """Apply redaction to a previously held ``pending_decision`` file inside ``workspace``."""
    raw_text = workspace.read_original(path)
    redaction = redact_content(raw_text)
    workspace.save_sanitized(path, redaction.sanitized_text)
    status = "redacted" if redaction.redaction_count > 0 else "analyzed"
    reason = (
        f"Sensitive config redacted ({redaction.redaction_count} token(s))"
        if redaction.redaction_count > 0
        else "Sensitive config approved after redaction check"
    )
    return ProcessedFileRecord(
        path=path,
        language=language,
        category=category,
        size=size,
        sha256=sha256,
        file_id=file_id,
        status=status,
        redaction_count=redaction.redaction_count,
        redaction_types=redaction.redaction_types,
        locations=redaction.locations,
        requires_human_review=True,
        reason=_truncate_reason(reason),
    )


def process_intake(
    scan_id: int,
    intake: IntakeResult,
    *,
    sensitive_action: SensitiveAction = SensitiveAction.ASK,
    workspace: Workspace | None = None,
) -> PrivacyGatewayResult:
    """Run privacy classification, secret detection, redaction, and workspace isolation."""
    ws = workspace if workspace is not None else Workspace(scan_id)
    ws.ensure_dirs()

    records: list[ProcessedFileRecord] = []
    lang_counts: Counter[str] = Counter()
    redaction_type_totals: Counter[str] = Counter()
    files_analyzed = 0
    files_excluded = 0
    redactions_total = 0
    sensitive_files: list[str] = []
    files_requiring_review: list[str] = []
    requires_decision = False

    for f in intake.files:
        classified = classify_file(f.path, f.content_bytes)
        category = classified.category
        language = f.language or classified.language
        text = f.text if f.text is not None else classified.normalized_text

        if not f.is_supported or text is None:
            files_excluded += 1
            records.append(
                ProcessedFileRecord(
                    path=f.path,
                    language=language,
                    category=category if category in {"source", "config", "sensitive_config", "documentation", "binary"} else "config",
                    size=f.size,
                    sha256=f.sha256,
                    file_id=f.file_id,
                    status="excluded",
                    reason=_truncate_reason(f.rejection_reason or classified.reason or "Unsupported or binary file"),
                )
            )
            continue

        if category == "sensitive_config":
            sensitive_files.append(f.path)
            if sensitive_action == SensitiveAction.EXCLUDE:
                files_excluded += 1
                records.append(
                    ProcessedFileRecord(
                        path=f.path,
                        language=language,
                        category="sensitive_config",
                        size=f.size,
                        sha256=f.sha256,
                        file_id=f.file_id,
                        status="excluded",
                        requires_human_review=True,
                        reason="Sensitive configuration file excluded by policy",
                    )
                )
                continue

            if sensitive_action == SensitiveAction.ASK:
                # Hold original securely; do NOT write to sanitized/ until developer approves.
                ws.save_original(f.path, text)
                requires_decision = True
                files_requiring_review.append(f.path)
                records.append(
                    ProcessedFileRecord(
                        path=f.path,
                        language=language,
                        category="sensitive_config",
                        size=f.size,
                        sha256=f.sha256,
                        file_id=f.file_id,
                        status="pending_decision",
                        requires_human_review=True,
                        reason="Sensitive configuration awaiting user decision (exclude/redact/cancel)",
                    )
                )
                continue

        # Standard analyzable file (or sensitive_config with SensitiveAction.REDACT)
        record = _persist_sanitized_file(f, text=text, workspace=ws, category=category)
        records.append(record)
        files_analyzed += 1
        if language:
            lang_counts[language] += 1
        redactions_total += record.redaction_count
        redaction_type_totals.update(record.redaction_types)
        if record.requires_human_review:
            files_requiring_review.append(f.path)

    privacy_summary: dict[str, Any] = {
        "redactions_total": redactions_total,
        "redaction_types": dict(redaction_type_totals),
        "sensitive_files": sorted(sensitive_files),
        "files_requiring_review": sorted(set(files_requiring_review)),
        "files_with_redactions": sum(1 for r in records if r.redaction_count > 0),
        "sensitive_action": sensitive_action.value,
        "original_sanitized_separated": True,
    }

    notes = list(intake.notes)
    if sensitive_files:
        notes.append(f"Detected {len(sensitive_files)} sensitive configuration file(s).")
    if redactions_total:
        notes.append(f"Redacted {redactions_total} secret(s) before storing sanitized workspace.")

    ws.write_metadata(
        {
            "scan_id": scan_id,
            "source_type": intake.source_type,
            "privacy_summary": privacy_summary,
            "rejected_files": intake.rejected_files,
        }
    )

    logger.info(
        "Privacy gateway processed scan_id=%s files=%d analyzed=%d excluded=%d redactions=%d",
        scan_id,
        len(records),
        files_analyzed,
        files_excluded,
        redactions_total,
    )

    return PrivacyGatewayResult(
        file_records=records,
        languages=dict(lang_counts),
        files_total=len(records),
        files_analyzed=files_analyzed,
        files_excluded=files_excluded,
        redactions_total=redactions_total,
        requires_decision=requires_decision,
        privacy_summary=privacy_summary,
        notes=notes,
    )
