"""Bounded multi-agent orchestrator enforcing privacy, timeouts, retries, and message isolation."""

from __future__ import annotations

import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any

from app.core.exceptions import ConflictError
from app.services.agents.detection_agent import DetectionAgent
from app.services.agents.investigation_agent import InvestigationAgent
from app.services.agents.messages import (
    AgentContext,
    AgentDisagreement,
    AgentMessage,
    AgentName,
    AgentStepAudit,
    BaseAgent,
    DetectionReport,
    InvestigationReport,
    MultiAgentResult,
    RecommendationReport,
    ValidationReport,
    ZeroDayAgentReport,
)
from app.services.agents.recommendation_agent import RecommendationAgent
from app.services.agents.validation_agent import ValidationAgent
from app.services.agents.zero_day_agent import ZeroDayAgent
from app.services.ai.orchestrator import AIOrchestrator
from app.services.detection.secret_rules import scan_secrets
from app.services.detection.types import SourceFile

logger = logging.getLogger(__name__)


def _sanitize_context_files(files: dict[str, str], *, allow_ai: bool) -> tuple[dict[str, str], list[str]]:
    """Run Gourinandhana's outbound privacy guard over input files before agents see them."""
    notes: list[str] = []
    cleaned: dict[str, str] = {}

    sanitize_fn = None
    try:
        from app.services.ingestion.ai_guard import sanitize_outbound

        sanitize_fn = sanitize_outbound
    except Exception:
        sanitize_fn = None

    for path, content in files.items():
        if not isinstance(content, str):
            continue
        if sanitize_fn is not None:
            try:
                cleaned[path] = sanitize_fn(content, context=f"agent:{path}")
                continue
            except ConflictError:
                raise
        # Fail-closed check when ai_guard is absent: reject unredacted high-confidence secrets if AI is allowed,
        # otherwise block secret leakage by refusing raw unredacted files with secrets.
        secret_hits = scan_secrets(SourceFile(path, "python", content))
        if secret_hits:
            if allow_ai:
                raise ConflictError(f"Blocked unredacted secrets in '{path}' while ai_guard is unavailable.")
            notes.append(f"Privacy filter withheld raw secret-bearing lines in '{path}' from agent context.")
            # Replace flagged lines safely while preserving line count
            lines = content.splitlines()
            flagged_lines = {hit.line_start for hit in secret_hits}
            cleaned[path] = "\n".join(
                "[REDACTED_BY_AGENT_PRIVACY_GUARD]" if idx in flagged_lines else line
                for idx, line in enumerate(lines, start=1)
            )
        else:
            cleaned[path] = content

    return cleaned, notes


def _detect_disagreements(
    detection: DetectionReport,
    investigation: InvestigationReport,
    zero_day: ZeroDayAgentReport,
    validation: ValidationReport,
) -> list[AgentDisagreement]:
    disagreements: list[AgentDisagreement] = []
    trace_by_file = {t.file_path for t in investigation.traces}

    # 1. Detection flagged weak/uncertain issue vs Investigation found concrete trace (or vice versa)
    for grp in detection.groups:
        if grp.needs_review and grp.file_path in trace_by_file:
            disagreements.append(
                AgentDisagreement(
                    topic="finding_confidence",
                    file_path=grp.file_path,
                    agents=[AgentName.DETECTION.value, AgentName.INVESTIGATION.value],
                    positions={
                        AgentName.DETECTION.value: f"Flagged '{grp.vuln_type}' as uncertain/needs_review (conf={grp.confidence:.2f})",
                        AgentName.INVESTIGATION.value: "Produced source-to-sink trace for this file",
                    },
                )
            )

    # 2. Zero-Day candidate vs Detection finding on same file
    det_files = {g.file_path for g in detection.groups}
    for zd in zero_day.assessments:
        if zd.classification.value == "Potential zero-day candidate" and zd.file_path in det_files:
            disagreements.append(
                AgentDisagreement(
                    topic="known_vs_zero_day_candidate",
                    file_path=zd.file_path,
                    agents=[AgentName.DETECTION.value, AgentName.ZERO_DAY.value],
                    positions={
                        AgentName.DETECTION.value: "Matched low-confidence or partial known pattern",
                        AgentName.ZERO_DAY.value: "Classified as Potential zero-day candidate due to anomaly + flow",
                    },
                )
            )

    # 3. Validation rejected claims from upstream agents
    for rej in validation.rejected_claims:
        disagreements.append(
            AgentDisagreement(
                topic="invalid_evidence_or_location",
                file_path=rej.file_path or "<missing>",
                agents=[rej.agent, AgentName.VALIDATION.value],
                positions={
                    rej.agent: f"Proposed claim '{rej.claim_id}' at lines {rej.line_start}-{rej.line_end}",
                    AgentName.VALIDATION.value: f"Rejected: {rej.reason}",
                },
            )
        )

    return disagreements


class AgentOrchestrator:
    """Controls bounded sequential execution of the 5 specialized agents."""

    MAX_STEPS = 5

    def __init__(
        self,
        *,
        step_timeout_seconds: float = 10.0,
        max_retries: int = 1,
        ai_orchestrator: AIOrchestrator | None = None,
        detection_agent: BaseAgent | None = None,
        investigation_agent: BaseAgent | None = None,
        zero_day_agent: BaseAgent | None = None,
        validation_agent: BaseAgent | None = None,
        recommendation_agent: BaseAgent | None = None,
    ) -> None:
        self.step_timeout_seconds = max(0.01, float(step_timeout_seconds))
        self.max_retries = max(0, min(1, int(max_retries)))  # hard cap: at most 1 retry
        self._running = False

        self.detection_agent = detection_agent or DetectionAgent()
        self.investigation_agent = investigation_agent or InvestigationAgent()
        self.zero_day_agent = zero_day_agent or ZeroDayAgent()
        self.validation_agent = validation_agent or ValidationAgent()
        self.recommendation_agent = recommendation_agent or RecommendationAgent(ai_orchestrator=ai_orchestrator)

    def _invoke_bounded(
        self,
        agent: BaseAgent,
        msg: AgentMessage,
    ) -> tuple[AgentMessage | None, AgentStepAudit]:
        """Run a single agent with timeout and at most ``self.max_retries`` retry."""
        started = time.perf_counter()
        last_error: str | None = None
        timed_out = False
        attempts = 0

        for attempt in range(1, self.max_retries + 2):
            attempts = attempt
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(agent.run, msg)
                try:
                    reply = future.result(timeout=self.step_timeout_seconds)
                    if not isinstance(reply, AgentMessage):
                        raise ValueError(f"Agent '{agent.name.value}' returned non-AgentMessage response.")
                    duration = int((time.perf_counter() - started) * 1000)
                    status = "retried" if attempt > 1 else "completed"
                    return reply, AgentStepAudit(
                        agent_name=agent.name.value,
                        status=status,
                        attempts=attempts,
                        duration_ms=duration,
                    )
                except FutureTimeoutError:
                    timed_out = True
                    last_error = f"Timed out after {self.step_timeout_seconds}s"
                    logger.warning("Agent '%s' timed out on attempt %d", agent.name.value, attempt)
                except Exception as exc:
                    timed_out = False
                    last_error = f"{type(exc).__name__}: {exc}"
                    logger.warning("Agent '%s' failed on attempt %d: %s", agent.name.value, attempt, last_error)

        duration = int((time.perf_counter() - started) * 1000)
        return None, AgentStepAudit(
            agent_name=agent.name.value,
            status="timed_out" if timed_out else "failed",
            attempts=attempts,
            duration_ms=duration,
            error=last_error,
        )

    def run(
        self,
        *,
        sanitized_files: dict[str, str],
        languages: dict[str, str | None] | None = None,
        static_findings: list[dict[str, Any]] | None = None,
        anomaly_reports: list[dict[str, Any]] | None = None,
        scan_id: int | None = None,
        allow_ai: bool = False,
        extra_claims: list[dict[str, Any]] | None = None,
    ) -> MultiAgentResult:
        """Execute the 5-agent workflow in fixed order with zero recursion."""
        if self._running:
            raise RuntimeError("Recursive agent orchestrator invocation is forbidden.")

        self._running = True
        correlation_id = uuid.uuid4().hex[:12]
        message_log: list[AgentMessage] = []
        step_audits: list[AgentStepAudit] = []
        notes: list[str] = []

        try:
            safe_files, privacy_notes = _sanitize_context_files(sanitized_files, allow_ai=allow_ai)
            notes.extend(privacy_notes)

            ctx = AgentContext(
                scan_id=scan_id,
                sanitized_files=safe_files,
                languages=languages or {},
                static_findings=list(static_findings or []),
                anomaly_reports=list(anomaly_reports or []),
                allow_ai=allow_ai,
            )

            # Step 1: Detection Agent
            det_req = AgentMessage(
                sender=AgentName.ORCHESTRATOR.value,
                recipient=AgentName.DETECTION.value,
                message_type="run_detection_review",
                payload=ctx.model_dump(mode="json"),
                correlation_id=correlation_id,
            )
            message_log.append(det_req)
            det_reply, det_audit = self._invoke_bounded(self.detection_agent, det_req)
            step_audits.append(det_audit)
            if det_reply is not None:
                message_log.append(det_reply)
                detection_report = DetectionReport.model_validate(det_reply.payload)
            else:
                detection_report = DetectionReport(notes=["DetectionAgent failed; continuing with empty groups."])
                notes.append(f"DetectionAgent failed: {det_audit.error}")

            # Step 2: Investigation Agent
            inv_req = AgentMessage(
                sender=AgentName.ORCHESTRATOR.value,
                recipient=AgentName.INVESTIGATION.value,
                message_type="run_investigation",
                payload={"context": ctx.model_dump(mode="json"), "detection": detection_report.model_dump(mode="json")},
                correlation_id=correlation_id,
            )
            message_log.append(inv_req)
            inv_reply, inv_audit = self._invoke_bounded(self.investigation_agent, inv_req)
            step_audits.append(inv_audit)
            if inv_reply is not None:
                message_log.append(inv_reply)
                investigation_report = InvestigationReport.model_validate(inv_reply.payload)
            else:
                investigation_report = InvestigationReport(notes=["InvestigationAgent failed; no traces available."])
                notes.append(f"InvestigationAgent failed: {inv_audit.error}")

            # Step 3: Zero-Day Assessment Agent
            zd_req = AgentMessage(
                sender=AgentName.ORCHESTRATOR.value,
                recipient=AgentName.ZERO_DAY.value,
                message_type="run_zero_day_assessment",
                payload={
                    "context": ctx.model_dump(mode="json"),
                    "investigation": investigation_report.model_dump(mode="json"),
                },
                correlation_id=correlation_id,
            )
            message_log.append(zd_req)
            zd_reply, zd_audit = self._invoke_bounded(self.zero_day_agent, zd_req)
            step_audits.append(zd_audit)
            if zd_reply is not None:
                message_log.append(zd_reply)
                zero_day_report = ZeroDayAgentReport.model_validate(zd_reply.payload)
            else:
                zero_day_report = ZeroDayAgentReport(notes=["ZeroDayAgent failed; human review required."])
                notes.append(f"ZeroDayAgent failed: {zd_audit.error}")

            # Step 4: Validation Agent
            val_req = AgentMessage(
                sender=AgentName.ORCHESTRATOR.value,
                recipient=AgentName.VALIDATION.value,
                message_type="run_validation",
                payload={
                    "context": ctx.model_dump(mode="json"),
                    "detection": detection_report.model_dump(mode="json"),
                    "investigation": investigation_report.model_dump(mode="json"),
                    "zero_day": zero_day_report.model_dump(mode="json"),
                    "extra_claims": extra_claims or [],
                },
                correlation_id=correlation_id,
            )
            message_log.append(val_req)
            val_reply, val_audit = self._invoke_bounded(self.validation_agent, val_req)
            step_audits.append(val_audit)
            if val_reply is not None:
                message_log.append(val_reply)
                validation_report = ValidationReport.model_validate(val_reply.payload)
            else:
                validation_report = ValidationReport(flagged_for_review=["validation_agent_failed"])
                notes.append(f"ValidationAgent failed: {val_audit.error}")

            # Step 5: Recommendation Agent
            rec_req = AgentMessage(
                sender=AgentName.ORCHESTRATOR.value,
                recipient=AgentName.RECOMMENDATION.value,
                message_type="run_recommendations",
                payload={
                    "context": ctx.model_dump(mode="json"),
                    "detection": detection_report.model_dump(mode="json"),
                    "validation": validation_report.model_dump(mode="json"),
                },
                correlation_id=correlation_id,
            )
            message_log.append(rec_req)
            rec_reply, rec_audit = self._invoke_bounded(self.recommendation_agent, rec_req)
            step_audits.append(rec_audit)
            if rec_reply is not None:
                message_log.append(rec_reply)
                rec_report = RecommendationReport.model_validate(rec_reply.payload)
            else:
                rec_report = RecommendationReport(notes=["RecommendationAgent failed."])
                notes.append(f"RecommendationAgent failed: {rec_audit.error}")

            disagreements = _detect_disagreements(
                detection_report, investigation_report, zero_day_report, validation_report
            )

            any_step_failed = any(a.status in {"failed", "timed_out"} for a in step_audits)
            all_failed = all(a.status in {"failed", "timed_out"} for a in step_audits)
            needs_review = bool(
                any_step_failed
                or disagreements
                or validation_report.rejected_count > 0
                or zero_day_report.candidates_count > 0
                or any(a.requires_human_review for a in zero_day_report.assessments)
                or any(g.needs_review for g in detection_report.groups)
            )
            status = "failed" if all_failed else ("partial" if any_step_failed else "completed")

            return MultiAgentResult(
                status=status,
                detection=detection_report,
                investigation=investigation_report,
                zero_day=zero_day_report,
                validation=validation_report,
                recommendations=rec_report,
                disagreements=disagreements,
                needs_human_review=needs_review,
                step_audits=step_audits,
                message_log=message_log,
                notes=notes,
            )
        finally:
            self._running = False
