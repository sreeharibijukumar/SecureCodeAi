"""Recommendation Agent: generates secure coding guidance without modifying source code."""

from __future__ import annotations

from app.services.agents.messages import (
    AgentContext,
    AgentMessage,
    AgentName,
    BaseAgent,
    DetectionReport,
    RecommendationItem,
    RecommendationReport,
    ValidationReport,
)
from app.services.ai.explain import explain_finding
from app.services.ai.orchestrator import AIOrchestrator
from app.services.detection.explanations import build_explanation, build_recommendation
from app.services.detection.standards import CATALOG, normalize_vuln_type


class RecommendationAgent(BaseAgent):
    """Generates non-destructive remediation guidance for verified findings."""

    name = AgentName.RECOMMENDATION

    def __init__(self, ai_orchestrator: AIOrchestrator | None = None) -> None:
        self._ai = ai_orchestrator

    def run(self, message: AgentMessage) -> AgentMessage:
        ctx = AgentContext.model_validate(message.payload.get("context", {}))
        detection = DetectionReport.model_validate(message.payload.get("detection", {}))
        validation = ValidationReport.model_validate(message.payload.get("validation", {}))

        rejected_ids = {c.claim_id for c in validation.rejected_claims if c.agent == AgentName.DETECTION.value}
        items: list[RecommendationItem] = []
        notes: list[str] = []

        for grp in detection.groups:
            if grp.group_id in rejected_ids:
                notes.append(f"Skipped recommendation for rejected claim '{grp.group_id}'.")
                continue

            vtype = normalize_vuln_type(grp.vuln_type) or grp.vuln_type
            vc = CATALOG.get(vtype)
            title = vc.title if vc else f"Security Issue ({vtype})"
            guidance = build_recommendation(vtype)

            code = ctx.sanitized_files.get(grp.file_path, "")
            lines = code.splitlines()
            snippet = "\n".join(lines[max(0, grp.line_start - 1) : min(len(lines), grp.line_end + 1)])

            if self._ai is not None and ctx.allow_ai and snippet:
                exp_result = explain_finding(
                    self._ai,
                    vuln_type=vtype,
                    file_path=grp.file_path,
                    line_start=grp.line_start,
                    line_end=grp.line_end,
                    sanitized_snippet=snippet,
                )
                suggested_fix = str(exp_result["explanation"].get("fix") or guidance)
            else:
                suggested_fix = build_explanation(vtype, grp.file_path, grp.line_start, grp.line_end).get("fix", guidance)

            items.append(
                RecommendationItem(
                    file_path=grp.file_path,
                    line_start=grp.line_start,
                    line_end=grp.line_end,
                    vulnerability_type=vtype,
                    title=title,
                    guidance=guidance,
                    suggested_fix=suggested_fix,
                    auto_applied=False,
                    requires_human_review=grp.needs_review,
                )
            )

        report = RecommendationReport(recommendations=items, notes=notes)
        return AgentMessage(
            sender=self.name.value,
            recipient=AgentName.ORCHESTRATOR.value,
            message_type="recommendation_report",
            payload=report.model_dump(mode="json"),
            correlation_id=message.correlation_id,
        )
