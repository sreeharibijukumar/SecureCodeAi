"""Validation Agent: verifies every agent claim against actual sanitized source lines."""

from __future__ import annotations

from typing import Any

from app.services.agents.messages import (
    AgentContext,
    AgentMessage,
    AgentName,
    BaseAgent,
    DetectionReport,
    InvestigationReport,
    ValidationClaimCheck,
    ValidationReport,
    ZeroDayAgentReport,
)


def _check_location(
    sanitized_files: dict[str, str],
    file_path: str,
    line_start: int,
    line_end: int,
    *,
    has_evidence: bool = True,
) -> tuple[bool, str]:
    if not file_path or file_path not in sanitized_files:
        return False, f"File '{file_path}' does not exist in sanitized scan workspace."

    lines = sanitized_files[file_path].splitlines()
    total_lines = len(lines)
    if total_lines == 0:
        return False, f"File '{file_path}' is empty; line reference {line_start} is invalid."
    if line_start < 1 or line_end < line_start:
        return False, f"Invalid line range {line_start}-{line_end} in '{file_path}'."
    if line_start > total_lines or line_end > total_lines:
        return (
            False,
            f"Line range {line_start}-{line_end} exceeds actual length ({total_lines} lines) of '{file_path}'.",
        )
    if not has_evidence:
        return False, f"Claim in '{file_path}:{line_start}' lacks supporting evidence."
    return True, "Verified against sanitized source lines."


class ValidationAgent(BaseAgent):
    """Rejects invalid file paths, nonexistent lines, and unsupported claims."""

    name = AgentName.VALIDATION

    def run(self, message: AgentMessage) -> AgentMessage:
        ctx = AgentContext.model_validate(message.payload.get("context", {}))
        detection = DetectionReport.model_validate(message.payload.get("detection", {}))
        investigation = InvestigationReport.model_validate(message.payload.get("investigation", {}))
        zero_day = ZeroDayAgentReport.model_validate(message.payload.get("zero_day", {}))
        extra_claims: list[dict[str, Any]] = list(message.payload.get("extra_claims") or [])

        checks: list[ValidationClaimCheck] = []
        rejected: list[ValidationClaimCheck] = []
        flagged: list[str] = []

        def _record(
            agent: str,
            claim_id: str,
            file_path: str,
            line_start: int,
            line_end: int,
            *,
            has_evidence: bool = True,
        ) -> None:
            ok, reason = _check_location(
                ctx.sanitized_files, file_path, line_start, line_end, has_evidence=has_evidence
            )
            chk = ValidationClaimCheck(
                agent=agent,
                claim_id=claim_id,
                file_path=file_path,
                line_start=line_start,
                line_end=line_end,
                valid=ok,
                reason=reason,
                needs_human_review=not ok,
            )
            checks.append(chk)
            if not ok:
                rejected.append(chk)
                flagged.append(f"{agent}:{claim_id}")

        for grp in detection.groups:
            _record(
                AgentName.DETECTION.value,
                grp.group_id,
                grp.file_path,
                grp.line_start,
                grp.line_end,
                has_evidence=bool(grp.finding_indices or grp.sources),
            )

        for trace in investigation.traces:
            _record(
                AgentName.INVESTIGATION.value,
                trace.claim_id,
                trace.file_path,
                trace.line_start,
                trace.line_end,
                has_evidence=bool(trace.evidence and trace.attack_path),
            )

        for idx, assessment in enumerate(zero_day.assessments, start=1):
            if not assessment.source_locations:
                if assessment.classification.value in {"Potential zero-day candidate", "Known vulnerability"}:
                    _record(
                        AgentName.ZERO_DAY.value,
                        f"zd-{idx}",
                        assessment.file_path,
                        1,
                        1,
                        has_evidence=False,
                    )
                continue
            for loc_idx, loc in enumerate(assessment.source_locations, start=1):
                _record(
                    AgentName.ZERO_DAY.value,
                    f"zd-{idx}.{loc_idx}",
                    str(loc.get("file_path") or assessment.file_path),
                    int(loc.get("line_start") or 0),
                    int(loc.get("line_end") or 0),
                    has_evidence=bool(assessment.evidence),
                )

        # Validate any externally supplied claims (e.g., from tests or LLM payloads)
        for idx, claim in enumerate(extra_claims, start=1):
            if not isinstance(claim, dict):
                continue
            _record(
                str(claim.get("agent") or "external"),
                str(claim.get("claim_id") or f"ext-{idx}"),
                str(claim.get("file_path") or ""),
                int(claim.get("line_start") or 0),
                int(claim.get("line_end") or 0),
                has_evidence=bool(claim.get("evidence", True)),
            )

        report = ValidationReport(
            checks=checks,
            rejected_claims=rejected,
            flagged_for_review=flagged,
            valid_count=sum(1 for c in checks if c.valid),
            rejected_count=len(rejected),
        )
        return AgentMessage(
            sender=self.name.value,
            recipient=AgentName.ORCHESTRATOR.value,
            message_type="validation_report",
            payload=report.model_dump(mode="json"),
            correlation_id=message.correlation_id,
        )
