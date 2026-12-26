"""Zero-Day Assessment Agent: evaluates anomalies and converging signals."""

from __future__ import annotations

from typing import Any

from app.services.agents.messages import (
    AgentContext,
    AgentMessage,
    AgentName,
    BaseAgent,
    InvestigationReport,
    ZeroDayAgentReport,
)
from app.services.zero_day.assessor import ZeroDayClassification, assess_scan


class ZeroDayAgent(BaseAgent):
    """Evaluates suspicious files for potential zero-day candidates without claiming confirmation."""

    name = AgentName.ZERO_DAY

    def run(self, message: AgentMessage) -> AgentMessage:
        ctx = AgentContext.model_validate(message.payload.get("context", {}))
        investigation = InvestigationReport.model_validate(message.payload.get("investigation", {}))

        data_flow_by_file: dict[str, list[dict[str, Any]]] = {}
        for trace in investigation.traces:
            if trace.source_expr and trace.source_expr != "ml_anomaly_indicator":
                data_flow_by_file.setdefault(trace.file_path, []).append(
                    {
                        "kind": "investigation_trace",
                        "claim_id": trace.claim_id,
                        "source_line": trace.source_line,
                        "sink_line": trace.sink_line,
                        "source": trace.source_expr,
                        "sink": trace.sink_expr,
                    }
                )

        assessments = assess_scan(
            sanitized_files=ctx.sanitized_files,
            languages=ctx.languages,
            findings=ctx.static_findings,
            anomaly_reports=ctx.anomaly_reports,
            data_flow_by_file=data_flow_by_file,
        )

        candidates = sum(
            1 for a in assessments if a.classification == ZeroDayClassification.POTENTIAL_ZERO_DAY_CANDIDATE
        )
        notes: list[str] = []
        if candidates:
            notes.append(
                f"Identified {candidates} potential zero-day candidate(s) requiring human verification (never confirmed)."
            )

        report = ZeroDayAgentReport(assessments=assessments, candidates_count=candidates, notes=notes)
        return AgentMessage(
            sender=self.name.value,
            recipient=AgentName.ORCHESTRATOR.value,
            message_type="zero_day_report",
            payload=report.model_dump(mode="json"),
            correlation_id=message.correlation_id,
        )
