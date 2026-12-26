"""Detection Agent: reviews findings and anomaly reports to group duplicates and related issues."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.services.agents.messages import (
    AgentContext,
    AgentMessage,
    AgentName,
    BaseAgent,
    DetectionGroup,
    DetectionReport,
)
from app.services.detection.standards import normalize_vuln_type

_RELATED_FAMILIES: dict[str, str] = {
    "sql_injection": "injection",
    "xss": "injection",
    "command_injection": "injection",
    "path_traversal": "filesystem_access",
    "ssrf": "network_egress",
    "hardcoded_secret": "secrets_crypto",
    "weak_crypto": "secrets_crypto",
    "insecure_deserialization": "unsafe_parsing",
}


class DetectionAgent(BaseAgent):
    """Reviews static findings and ML anomaly outputs without calling other agents."""

    name = AgentName.DETECTION

    def run(self, message: AgentMessage) -> AgentMessage:
        ctx = AgentContext.model_validate(message.payload)
        anomaly_flagged = {
            str(rep.get("file_path", ""))
            for rep in ctx.anomaly_reports
            if isinstance(rep, dict) and rep.get("is_anomalous") and rep.get("file_path")
        }

        groups: list[DetectionGroup] = []
        duplicate_count = 0

        # Group findings sharing file_path + normalized vuln_type within 2 lines.
        for idx, raw in enumerate(ctx.static_findings):
            if not isinstance(raw, dict):
                continue
            file_path = str(raw.get("file_path") or "")
            vtype = normalize_vuln_type(str(raw.get("vulnerability_type") or raw.get("vuln_type") or "")) or str(
                raw.get("vulnerability_type") or raw.get("vuln_type") or "unknown"
            )
            ls = int(raw.get("line_start") or 1)
            le = max(ls, int(raw.get("line_end") or ls))
            conf = float(raw.get("confidence") or 0.5)
            sev = str(raw.get("severity") or raw.get("severity_hint") or "Medium")
            sources = [str(s) for s in (raw.get("sources") or ([raw.get("source")] if raw.get("source") else []))]

            matched_group: DetectionGroup | None = None
            for grp in groups:
                if (
                    grp.file_path == file_path
                    and grp.vuln_type == vtype
                    and grp.line_start <= le + 2
                    and grp.line_end >= ls - 2
                ):
                    matched_group = grp
                    break

            if matched_group is not None:
                duplicate_count += 1
                matched_group.finding_indices.append(idx)
                matched_group.line_start = min(matched_group.line_start, ls)
                matched_group.line_end = max(matched_group.line_end, le)
                for s in sources:
                    if s and s not in matched_group.sources:
                        matched_group.sources.append(s)
                matched_group.confidence = min(0.99, round(max(matched_group.confidence, conf) + 0.05, 2))
            else:
                groups.append(
                    DetectionGroup(
                        group_id=f"det-{len(groups) + 1}",
                        file_path=file_path,
                        vuln_type=vtype,
                        line_start=ls,
                        line_end=le,
                        finding_indices=[idx],
                        sources=sources,
                        severity=sev,
                        confidence=max(0.0, min(1.0, conf)),
                        anomaly_aligned=(file_path in anomaly_flagged),
                        needs_review=bool(raw.get("needs_review")) or conf < 0.65,
                    )
                )

        # Identify related findings within the same file sharing an attack family
        by_file: dict[str, list[DetectionGroup]] = defaultdict(list)
        for grp in groups:
            by_file[grp.file_path].append(grp)

        related_pairs: list[dict[str, Any]] = []
        for fp, file_groups in by_file.items():
            for i in range(len(file_groups)):
                for j in range(i + 1, len(file_groups)):
                    g1, g2 = file_groups[i], file_groups[j]
                    fam1 = _RELATED_FAMILIES.get(g1.vuln_type)
                    fam2 = _RELATED_FAMILIES.get(g2.vuln_type)
                    if fam1 and fam1 == fam2:
                        related_pairs.append(
                            {
                                "file_path": fp,
                                "group_a": g1.group_id,
                                "group_b": g2.group_id,
                                "relationship": f"shared_{fam1}_surface",
                            }
                        )

        notes: list[str] = []
        if duplicate_count:
            notes.append(f"DetectionAgent consolidated {duplicate_count} duplicate/overlapping finding(s).")
        if anomaly_flagged and not groups:
            notes.append(
                f"Anomaly detector flagged {len(anomaly_flagged)} file(s) with no matching static rule findings."
            )

        report = DetectionReport(
            groups=groups,
            related_pairs=related_pairs,
            duplicate_count=duplicate_count,
            anomaly_flagged_files=sorted(anomaly_flagged),
            notes=notes,
        )
        return AgentMessage(
            sender=self.name.value,
            recipient=AgentName.ORCHESTRATOR.value,
            message_type="detection_report",
            payload=report.model_dump(mode="json"),
            correlation_id=message.correlation_id,
        )
