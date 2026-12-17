"""
Scan lifecycle orchestration

CREATED -> UPLOADING -> CLASSIFYING -> [AWAITING_DECISION] -> SANITIZING -> ANALYZING
        -> CORRELATING -> REPORTING -> COMPLETED          (error states: FAILED / CANCELLED / PARTIAL)

``prepare_scan`` runs inside the HTTP request (intake, classification, secret detection and
redaction are fast and local). ``run_analysis`` runs in a background task with its own database
session so the UI can poll progress.
"""
from __future__ import annotations

import logging
from collections import Counter
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.enums import AIMode, DecisionAction, ScanStatus, SensitiveAction
from app.core.exceptions import ConflictError
from app.models.project import Project
from app.models.scan import Scan
from app.models.scan_file import ScanFile
from app.models.user import User
from app.services import findings_store
from app.services.ai.analysis import AIFile, run_ai_analysis
from app.services.ai.factory import build_orchestrator
from app.services.detection import correlate, run_detection
from app.services.detection.types import SourceFile
from app.services.ingestion.privacy_gateway import process_intake, resolve_pending, write_to_workspace
from app.services.ingestion.types import IntakeResult
from app.services.ingestion.workspace import Workspace
from app.utils.time_utils import elapsed_ms, utcnow

logger = logging.getLogger(__name__)

DEFAULT_OPTIONS: dict[str, Any] = {
    "sensitive_action": SensitiveAction.ASK.value,
    "ai_mode": AIMode.AUTO.value,
    "allow_cloud": False,  # privacy first: cloud AI needs an explicit opt-in per scan
    "use_semgrep": True,
}


def normalize_options(raw: dict[str, Any] | None) -> dict[str, Any]:
    options = {**DEFAULT_OPTIONS, **(raw or {})}
    options["sensitive_action"] = SensitiveAction(options["sensitive_action"]).value
    options["ai_mode"] = AIMode(options["ai_mode"]).value
    options["allow_cloud"] = bool(options["allow_cloud"])
    options["use_semgrep"] = bool(options["use_semgrep"])
    return options


def _set_stage(db: Session, scan: Scan, status: ScanStatus, progress: int, message: str) -> None:
    scan.status = status.value
    scan.progress = progress
    scan.stage_message = message
    db.commit()


# ----------------------------------------------------------------------------- prepare
def prepare_scan(
    db: Session, *, user: User, project: Project, intake: IntakeResult, options: dict[str, Any] | None
) -> Scan:
    """Create the scan, classify/redact the input and store it in a temporary workspace."""
    opts = normalize_options(options)
    scan = Scan(
        owner_id=user.id,
        project_id=project.id,
        source_type=intake.source_type,
        source_ref=intake.source_ref,
        status=ScanStatus.UPLOADING.value,
        progress=3,
        stage_message="Receiving input",
        options=opts,
        started_at=utcnow(),
    )
    db.add(scan)
    db.commit()

    workspace = Workspace(scan.id)
    try:
        _set_stage(db, scan, ScanStatus.CLASSIFYING, 8, "Classifying files and detecting secrets")
        gateway = process_intake(intake, SensitiveAction(opts["sensitive_action"]))
        write_to_workspace(workspace, gateway.files)

        for processed in gateway.files:
            db.add(
                ScanFile(
                    scan_id=scan.id,
                    path=processed.path,
                    language=processed.language,
                    category=processed.category,
                    size=processed.size,
                    sha256=processed.sha256,
                    status=processed.status,
                    redaction_count=processed.redaction_count,
                    redaction_types=processed.redaction_types,
                    reason=processed.reason,
                )
            )

        scan.privacy_summary = gateway.privacy_summary
        scan.files_total = len(gateway.files) + len(gateway.skipped)
        scan.files_excluded = sum(1 for f in gateway.files if f.status == "excluded") + len(gateway.skipped)
        scan.redactions_total = gateway.privacy_summary["redactions_total"]
        scan.languages = dict(Counter(f.language for f in gateway.files if f.category == "source" and f.language))

        if gateway.pending_sensitive:
            scan.status = ScanStatus.AWAITING_DECISION.value
            scan.progress = 12
            scan.stage_message = "Sensitive configuration detected - choose how to proceed"
        else:
            scan.status = ScanStatus.CLASSIFYING.value
            scan.progress = 12
            scan.stage_message = "Ready to analyze"
        db.commit()
    except Exception:
        logger.exception("Scan %s could not be prepared", scan.id)
        workspace.destroy()
        scan.status = ScanStatus.FAILED.value
        scan.error = "The input could not be processed."
        scan.workspace_deleted = True
        db.commit()
        raise
    return scan


def apply_decision(db: Session, scan: Scan, action: DecisionAction) -> bool:
    """Apply the user's choice for sensitive files. Returns True when analysis should start."""
    if scan.status != ScanStatus.AWAITING_DECISION.value:
        raise ConflictError("This scan is not waiting for a decision.")

    workspace = Workspace(scan.id)
    pending = list(
        db.scalars(select(ScanFile).where(ScanFile.scan_id == scan.id, ScanFile.status == "pending_decision"))
    )

    if action == DecisionAction.CANCEL:
        workspace.destroy()
        scan.status = ScanStatus.CANCELLED.value
        scan.stage_message = "Cancelled by user"
        scan.workspace_deleted = True
        scan.completed_at = utcnow()
        db.commit()
        return False

    excluded = resolve_pending(workspace, [p.path for p in pending], action)
    for scan_file in pending:
        if scan_file.path in excluded:
            scan_file.status = "excluded"
            scan_file.reason = f"{scan_file.reason or 'Sensitive file'} (excluded by choice)"
            scan_file.redaction_count = 0
            scan_file.redaction_types = {}
        else:
            scan_file.status = "redacted"

    db.flush()  # the session does not autoflush: make the status changes visible to the queries below
    summary = dict(scan.privacy_summary or {})
    summary["sensitive_action"] = action.value
    summary["sensitive_files"] = [
        {"path": f.path, "reason": f.reason, "status": f.status}
        for f in db.scalars(select(ScanFile).where(ScanFile.scan_id == scan.id, ScanFile.category == "sensitive_config"))
    ]
    summary["excluded_files"] = [
        {"path": f.path, "reason": f.reason}
        for f in db.scalars(select(ScanFile).where(ScanFile.scan_id == scan.id, ScanFile.status == "excluded"))
    ]
    summary["redactions_total"] = sum(
        f.redaction_count for f in db.scalars(select(ScanFile).where(ScanFile.scan_id == scan.id))
    )
    scan.privacy_summary = summary
    scan.redactions_total = summary["redactions_total"]
    scan.files_excluded = len(summary["excluded_files"]) + summary.get("skipped_total", 0)
    scan.status = ScanStatus.CLASSIFYING.value
    scan.stage_message = "Decision recorded"
    db.commit()
    return True


# ---------------------------------------------------------------------------- analysis
def run_analysis(scan_id: int) -> None:
    """Background entry point: never raises, always leaves the scan in a terminal state."""
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        try:
            _run(db, scan)
        except Exception:
            logger.exception("Scan %s failed", scan_id)
            db.rollback()
            scan = db.get(Scan, scan_id)
            if scan is not None:
                scan.status = ScanStatus.FAILED.value
                scan.error = "The analysis failed unexpectedly. No findings were produced."
                scan.stage_message = "Failed"
                scan.completed_at = utcnow()
                scan.workspace_deleted = True
                Workspace(scan_id).destroy()
                db.commit()


def _run(db: Session, scan: Scan) -> None:
    from app.services.reporting.markdown_report import generate_report

    options = normalize_options(scan.options)
    workspace = Workspace(scan.id)
    if not workspace.exists():
        raise ConflictError("The scan workspace no longer exists.")

    _set_stage(db, scan, ScanStatus.SANITIZING, 15, "Preparing sanitized workspace")
    files = list(
        db.scalars(
            select(ScanFile).where(
                ScanFile.scan_id == scan.id, ScanFile.category == "source", ScanFile.status.in_(["analyzed", "redacted"])
            )
        )
    )
    sources: list[SourceFile] = []
    original_texts: dict[str, str] = {}
    sanitized_texts: dict[str, str] = {}
    for scan_file in files:
        if not scan_file.language or not workspace.has_original(scan_file.path):
            continue
        original = workspace.read_original(scan_file.path)
        original_texts[scan_file.path] = original
        sanitized_texts[scan_file.path] = workspace.read_sanitized(scan_file.path)
        sources.append(SourceFile(scan_file.path, scan_file.language, original))

    # ---- deterministic analysis ------------------------------------------------------
    _set_stage(db, scan, ScanStatus.ANALYZING, 30, "Running static analysis")
    detection = run_detection(sources, workspace_dir=workspace.original_dir, use_semgrep=options["use_semgrep"])
    static_findings = correlate(detection.findings, original_texts)
    notes: list[str] = list(detection.notes)

    # ---- AI contextual analysis ------------------------------------------------------
    raw_all = list(detection.findings)
    ai_status, ai_provider, ai_is_llm = "disabled", None, False
    verdicts: list[dict[str, Any]] = []
    if options["ai_mode"] != AIMode.NONE.value:
        _set_stage(db, scan, ScanStatus.ANALYZING, 55, "Running contextual AI analysis")
        orchestrator = build_orchestrator(db, mode=options["ai_mode"], allow_cloud=options["allow_cloud"])
        ai_files = [AIFile(s.path, s.language, sanitized_texts[s.path]) for s in sources]
        ai_result = run_ai_analysis(orchestrator, ai_files, static_findings)
        raw_all.extend(ai_result.raw_findings)
        verdicts = ai_result.verdicts
        ai_status, ai_provider, ai_is_llm = ai_result.status, ai_result.provider, ai_result.is_llm
        notes.extend(n for n in ai_result.notes if n not in notes)
        if orchestrator.redactions:
            summary = dict(scan.privacy_summary or {})
            summary["ai_guard_redactions"] = orchestrator.redactions
            scan.privacy_summary = summary
    else:
        notes.append("AI analysis was disabled for this scan (static analysis only).")

    # ---- correlation, standards mapping, severity --------------------------------------
    _set_stage(db, scan, ScanStatus.CORRELATING, 75, "Correlating findings and mapping standards")
    final = correlate(raw_all, original_texts)
    findings_store.apply_verdicts(final, verdicts)
    findings_store.persist_findings(db, scan, final, sanitized_texts)

    scan.findings_total = len(final)
    scan.files_analyzed = len(sources)
    scan.engines_used = detection.engines_used + ([f"llm:{ai_provider}"] if ai_is_llm and ai_provider else [])
    scan.notes = notes
    scan.ai_provider, scan.ai_is_llm, scan.ai_status = ai_provider, ai_is_llm, ai_status
    db.commit()

    # ---- report ------------------------------------------------------------------------
    _set_stage(db, scan, ScanStatus.REPORTING, 90, "Generating Markdown report")
    now = utcnow()
    partial = detection.partial or ai_status == "partial"
    scan.status = ScanStatus.PARTIAL.value if partial else ScanStatus.COMPLETED.value
    scan.progress = 100
    scan.stage_message = "Completed with warnings" if partial else "Completed"
    scan.completed_at = now
    scan.duration_ms = elapsed_ms(scan.started_at or now, now)
    scan.expires_at = now + timedelta(hours=settings.workspace_retention_hours)
    db.commit()
    generate_report(db, scan)


# --------------------------------------------------------------------------- retention
def delete_workspace(db: Session, scan: Scan) -> None:
    Workspace(scan.id).destroy()
    scan.workspace_deleted = True
    db.commit()


def cleanup_expired_workspaces(db: Session) -> int:
    """Delete temporary source copies of scans whose retention period elapsed (spec 13.4)."""
    now = utcnow()
    expired = list(
        db.scalars(
            select(Scan).where(Scan.workspace_deleted.is_(False), Scan.expires_at.is_not(None), Scan.expires_at < now)
        )
    )
    for scan in expired:
        Workspace(scan.id).destroy()
        scan.workspace_deleted = True
    if expired:
        db.commit()
    return len(expired)