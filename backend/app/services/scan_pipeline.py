"""Scan pipeline integrating intake, privacy gateway, workspace isolation, and ML anomaly detection."""

from __future__ import annotations

import hashlib
import logging
import time
from datetime import timedelta
from pathlib import PurePosixPath
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.enums import DecisionAction, FindingStatus, ScanStatus, SensitiveAction, Severity
from app.core.exceptions import ConflictError
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.scan_file import ScanFile
from app.models.user import User
from app.services.anomaly import AnomalyReport, analyze_sanitized_files
from app.services.ingestion.ai_guard import sanitize_outbound
from app.services.ingestion.privacy_gateway import process_intake, redact_pending_file
from app.services.ingestion.types import IntakeResult
from app.services.ingestion.workspace import Workspace
from app.utils.time_utils import utcnow

logger = logging.getLogger(__name__)

_RISK_TO_SEVERITY: dict[str, str] = {
    "high": Severity.MEDIUM.value,
    "medium": Severity.LOW.value,
    "low": Severity.INFORMATIONAL.value,
}


def _extract_sanitized_snippet(sanitized_text: str, line_start: int, line_end: int, context_lines: int = 2) -> tuple[str, int]:
    """Slice a small snippet strictly from sanitized source text."""
    lines = sanitized_text.splitlines()
    if not lines:
        return "", 1
    start_idx = max(0, line_start - 1 - context_lines)
    end_idx = min(len(lines), max(line_start, line_end) + context_lines)
    return "\n".join(lines[start_idx:end_idx]), start_idx + 1


def _anomaly_finding_from_report(scan_id: int, report: AnomalyReport, sanitized_text: str) -> Finding:
    """Convert a flagged ``AnomalyReport`` into a ``Finding`` ORM instance."""
    ev_lines = [ev["line_start"] for ev in report.evidence if isinstance(ev.get("line_start"), int)]
    line_start = min(ev_lines) if ev_lines else 1
    line_end = max(ev_lines) if ev_lines else line_start
    if line_end - line_start > 40:
        line_end = line_start

    snippet, snippet_start = _extract_sanitized_snippet(sanitized_text, line_start, line_end)
    # Double-check outbound privacy guard before persisting any code snippet to DB.
    safe_snippet = sanitize_outbound(snippet, context=f"finding:{report.file_path}")

    severity = _RISK_TO_SEVERITY.get(report.risk_classification, Severity.LOW.value)
    filename = PurePosixPath(report.file_path).name
    fingerprint = hashlib.sha256(
        f"{scan_id}:{report.file_path}:anomalous_code:{report.model_version}".encode("utf-8")
    ).hexdigest()[:32]

    rule_ids = [report.model_version] + [
        str(ind.get("feature", "")) for ind in report.suspicious_indicators[:3] if ind.get("feature")
    ]

    return Finding(
        scan_id=scan_id,
        file_path=report.file_path,
        line_start=line_start,
        line_end=line_end,
        code_snippet=safe_snippet,
        snippet_start=snippet_start,
        vulnerability_type="anomalous_code",
        title=f"Unusual code pattern detected in {filename}"[:160],
        cwe="N/A (Anomaly)",
        owasp="Behavioral Anomaly (ML Review Required)",
        cert_in=None,
        severity=severity,
        confidence=float(report.anomaly_score),
        sources=["anomaly_iforest"],
        detection_source="Anomaly",
        rule_ids=rule_ids,
        evidence=report.evidence,
        explanation=report.explanation_details,
        recommendation=report.explanation_details.get(
            "fix",
            "Review the flagged code locations for unsafe dynamic execution or obfuscated payloads.",
        ),
        status=FindingStatus.OPEN.value,
        needs_review=True,
        fingerprint=fingerprint,
    )


def prepare_scan(
    db: Session,
    *,
    user: User,
    project: Project,
    intake: IntakeResult,
    options: dict[str, Any],
) -> Scan:
    """Create a ``Scan``, execute privacy gateway + classification, and isolate workspace."""
    now = utcnow()
    scan = Scan(
        owner_id=user.id,
        project_id=project.id,
        source_type=intake.source_type,
        source_ref=intake.source_ref[:500] if intake.source_ref else None,
        status=ScanStatus.CLASSIFYING.value,
        progress=15,
        stage_message="Classifying files and scanning for sensitive data",
        options=dict(options),
        expires_at=now + timedelta(hours=settings.workspace_retention_hours),
    )
    db.add(scan)
    db.flush()  # allocate scan.id for isolated workspace path

    raw_action = options.get("sensitive_action", SensitiveAction.ASK.value)
    sensitive_action = SensitiveAction(raw_action)
    workspace = Workspace(scan.id)

    gateway = process_intake(
        scan.id,
        intake,
        sensitive_action=sensitive_action,
        workspace=workspace,
    )

    for rec in gateway.file_records:
        db.add(
            ScanFile(
                scan_id=scan.id,
                path=rec.path,
                language=rec.language,
                category=rec.category,
                size=rec.size,
                sha256=rec.sha256,
                status=rec.status,
                redaction_count=rec.redaction_count,
                redaction_types=rec.redaction_types,
                reason=rec.reason,
            )
        )

    scan.languages = gateway.languages
    scan.files_total = gateway.files_total
    scan.files_analyzed = gateway.files_analyzed
    scan.files_excluded = gateway.files_excluded
    scan.redactions_total = gateway.redactions_total
    scan.privacy_summary = gateway.privacy_summary
    scan.notes = gateway.notes

    if gateway.requires_decision:
        scan.status = ScanStatus.AWAITING_DECISION.value
        scan.progress = 25
        scan.stage_message = "Sensitive configuration detected; awaiting developer decision"
    else:
        scan.status = ScanStatus.SANITIZING.value
        scan.progress = 35
        scan.stage_message = "Sanitized workspace prepared for analysis"

    db.commit()
    db.refresh(scan)
    return scan


def apply_decision(db: Session, scan: Scan, action: DecisionAction) -> bool:
    """Resolve ``AWAITING_DECISION`` for sensitive configuration files."""
    if scan.status != ScanStatus.AWAITING_DECISION.value:
        raise ConflictError("This scan is not waiting for a sensitive-file decision.")

    pending_files = list(
        db.scalars(
            select(ScanFile).where(
                ScanFile.scan_id == scan.id,
                ScanFile.status == "pending_decision",
            )
        )
    )

    if action == DecisionAction.CANCEL:
        for sf in pending_files:
            sf.status = "excluded"
            sf.reason = "Scan cancelled by developer"
        scan.files_excluded += len(pending_files)
        scan.status = ScanStatus.CANCELLED.value
        scan.progress = 100
        scan.stage_message = "Scan cancelled by developer"
        scan.completed_at = utcnow()
        db.commit()
        return False

    workspace = Workspace(scan.id)
    summary = dict(scan.privacy_summary or {})
    notes = list(scan.notes or [])
    lang_counts = dict(scan.languages or {})
    redaction_types = dict(summary.get("redaction_types") or {})

    if action == DecisionAction.EXCLUDE:
        for sf in pending_files:
            sf.status = "excluded"
            sf.reason = "Sensitive configuration excluded by developer"
            scan.files_excluded += 1
        notes.append(f"Excluded {len(pending_files)} sensitive configuration file(s) per user choice.")
    elif action == DecisionAction.REDACT:
        for sf in pending_files:
            file_id = hashlib.sha256(f"{sf.path}:{sf.sha256}".encode("utf-8")).hexdigest()[:24]
            rec = redact_pending_file(
                path=sf.path,
                language=sf.language,
                category=sf.category,
                size=sf.size,
                sha256=sf.sha256 or "",
                file_id=file_id,
                workspace=workspace,
            )
            sf.status = rec.status
            sf.redaction_count = rec.redaction_count
            sf.redaction_types = rec.redaction_types
            sf.reason = rec.reason
            scan.files_analyzed += 1
            scan.redactions_total += rec.redaction_count
            if sf.language:
                lang_counts[sf.language] = lang_counts.get(sf.language, 0) + 1
            for key, count in rec.redaction_types.items():
                redaction_types[key] = redaction_types.get(key, 0) + count
        notes.append(f"Redacted {len(pending_files)} sensitive configuration file(s) per user choice.")

    summary["redactions_total"] = scan.redactions_total
    summary["redaction_types"] = redaction_types
    summary["decision_applied"] = action.value
    scan.languages = lang_counts
    scan.privacy_summary = summary
    scan.notes = notes
    scan.status = ScanStatus.SANITIZING.value
    scan.progress = 35
    scan.stage_message = "Sanitized workspace prepared for analysis"
    db.commit()
    return True


def run_analysis(scan_id: int, *, session_factory: Callable[[], Session] | None = None) -> None:
    """Execute downstream analysis strictly over sanitized workspace files."""
    factory = session_factory if session_factory is not None else SessionLocal
    started_perf = time.perf_counter()

    with factory() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.warning("run_analysis called for missing scan_id=%s", scan_id)
            return
        if scan.status == ScanStatus.CANCELLED.value:
            return

        try:
            scan.status = ScanStatus.ANALYZING.value
            scan.started_at = scan.started_at or utcnow()
            scan.progress = 50
            scan.stage_message = "Running ML anomaly detection on sanitized source"
            db.commit()

            workspace = Workspace(scan.id)
            scan_files = list(
                db.scalars(
                    select(ScanFile).where(
                        ScanFile.scan_id == scan.id,
                        ScanFile.status.in_(["analyzed", "redacted"]),
                    )
                )
            )

            sanitized_sources: list[tuple[str, str | None, str]] = []
            sanitized_by_path: dict[str, str] = {}
            for sf in scan_files:
                if sf.category != "source" or not workspace.has_sanitized(sf.path):
                    continue
                sanitized_text = workspace.read_sanitized(sf.path)
                # Enforce outbound guard on sanitized payload before downstream consumers.
                guarded_text = sanitize_outbound(sanitized_text, context=f"scan:{scan.id}:{sf.path}")
                sanitized_sources.append((sf.path, sf.language, guarded_text))
                sanitized_by_path[sf.path] = guarded_text

            anomaly_batch = analyze_sanitized_files(sanitized_sources)

            scan.status = ScanStatus.CORRELATING.value
            scan.progress = 80
            scan.stage_message = "Correlating anomaly scores and explanations"
            db.commit()

            created_findings = 0
            for report in anomaly_batch.reports:
                if report.is_anomalous:
                    finding = _anomaly_finding_from_report(
                        scan.id,
                        report,
                        sanitized_by_path.get(report.file_path, ""),
                    )
                    db.add(finding)
                    created_findings += 1

            engines = list(scan.engines_used or [])
            if "anomaly_iforest" not in engines:
                engines.append("anomaly_iforest")
            scan.engines_used = engines

            summary = dict(scan.privacy_summary or {})
            summary["anomaly_analysis"] = anomaly_batch.to_summary_dict()
            scan.privacy_summary = summary

            notes = list(scan.notes or [])
            notes.append(
                f"Anomaly detection ({anomaly_batch.model_version}) scored "
                f"{anomaly_batch.files_scored} file(s); flagged {anomaly_batch.anomalies_detected} for review."
            )
            scan.notes = notes
            scan.findings_total = (scan.findings_total or 0) + created_findings
            scan.status = ScanStatus.COMPLETED.value
            scan.progress = 100
            scan.stage_message = "Analysis complete"
            scan.completed_at = utcnow()
            scan.duration_ms = int((time.perf_counter() - started_perf) * 1000)
            db.commit()

            logger.info(
                "Completed scan_id=%s files_scored=%d anomalies=%d duration_ms=%d",
                scan.id,
                anomaly_batch.files_scored,
                anomaly_batch.anomalies_detected,
                scan.duration_ms,
            )
        except Exception:
            logger.exception("Scan analysis failed for scan_id=%s", scan_id)
            db.rollback()
            failed = db.get(Scan, scan_id)
            if failed is not None:
                failed.status = ScanStatus.FAILED.value
                failed.error = "Analysis failed due to an internal error."
                failed.stage_message = "Analysis failed"
                failed.completed_at = utcnow()
                db.commit()


def delete_workspace(db: Session, scan: Scan) -> None:
    """Delete a scan's temporary original/sanitized workspace from disk."""
    Workspace(scan.id).delete()
    scan.workspace_deleted = True
    db.commit()


def cleanup_expired_workspaces(db: Session) -> int:
    """Delete workspaces whose retention window has expired."""
    now = utcnow()
    expired = list(
        db.scalars(
            select(Scan).where(
                Scan.workspace_deleted.is_(False),
                Scan.expires_at.is_not(None),
                Scan.expires_at <= now,
            )
        )
    )
    removed = 0
    for scan in expired:
        if Workspace(scan.id).delete():
            removed += 1
        scan.workspace_deleted = True
    if expired:
        db.commit()
    return removed
