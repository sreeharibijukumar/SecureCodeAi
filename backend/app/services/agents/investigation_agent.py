"""Investigation Agent: traces source-to-sink paths, enclosing functions, and evidence lines."""

from __future__ import annotations

import ast
import re
from typing import Any

from app.services.agents.messages import (
    AgentContext,
    AgentMessage,
    AgentName,
    BaseAgent,
    DetectionReport,
    InvestigationReport,
    InvestigationTrace,
)

_C_STYLE_FUNC_RE = re.compile(
    r"(?:(?:public|private|protected|static|async|function)\s+)+(?:[\w<>\[\]]+\s+)?([A-Za-z_$]\w*)\s*\("
)


def _enclosing_python_function(source_text: str, target_line: int) -> tuple[str | None, list[str]]:
    """Return enclosing function name and called helper functions within the same module."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return None, []

    defined_funcs = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    enclosing: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            if start <= target_line <= end:
                if enclosing is None or start >= enclosing.lineno:
                    enclosing = node

    if enclosing is None:
        return None, sorted(defined_funcs)[:5]

    called_related: list[str] = []
    for sub in ast.walk(enclosing):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id in defined_funcs and sub.func.id != enclosing.name:
                if sub.func.id not in called_related:
                    called_related.append(sub.func.id)
    return enclosing.name, [enclosing.name, *called_related]


def _enclosing_generic_function(source_text: str, target_line: int) -> list[str]:
    lines = source_text.splitlines()
    for idx in range(min(target_line, len(lines)) - 1, -1, -1):
        match = _C_STYLE_FUNC_RE.search(lines[idx])
        if match:
            return [match.group(1)]
    return []


class InvestigationAgent(BaseAgent):
    """Traces source-to-sink relationships and attack paths using sanitized code."""

    name = AgentName.INVESTIGATION

    def run(self, message: AgentMessage) -> AgentMessage:
        ctx = AgentContext.model_validate(message.payload.get("context", {}))
        detection = DetectionReport.model_validate(message.payload.get("detection", {}))

        traces: list[InvestigationTrace] = []
        notes: list[str] = []

        for idx, grp in enumerate(detection.groups, start=1):
            code = ctx.sanitized_files.get(grp.file_path)
            if code is None:
                notes.append(f"Skipped trace for missing sanitized file '{grp.file_path}'.")
                continue

            # Aggregate taint evidence from underlying static findings in the group
            source_line = grp.line_start
            source_expr = "untrusted_or_local_input"
            sink_expr = grp.vuln_type
            ev_list: list[dict[str, Any]] = []

            for f_idx in grp.finding_indices:
                if 0 <= f_idx < len(ctx.static_findings):
                    f_dict = ctx.static_findings[f_idx]
                    for ev in f_dict.get("evidence", []):
                        if isinstance(ev, dict):
                            ev_list.append(ev)
                            if ev.get("kind") == "taint_flow":
                                source_line = int(ev.get("source_line") or source_line)
                                source_expr = str(ev.get("source") or source_expr)
                                sink_expr = str(ev.get("sink") or sink_expr)
                            elif ev.get("sink"):
                                sink_expr = str(ev["sink"])

            lines = code.splitlines()
            total_lines = len(lines)
            if total_lines == 0:
                continue

            sink_line = max(1, min(grp.line_start, total_lines))
            source_line = max(1, min(source_line, total_lines))
            lang = (ctx.languages.get(grp.file_path) or "").lower()

            if lang == "python" or grp.file_path.endswith(".py"):
                enclosing, related_funcs = _enclosing_python_function(code, sink_line)
            else:
                related_funcs = _enclosing_generic_function(code, sink_line)
                enclosing = related_funcs[0] if related_funcs else None

            fn_label = f"function '{enclosing}()'" if enclosing else "module scope"
            attack_path = [
                f"Entry/Source ({grp.file_path}:{source_line}): {source_expr}",
                f"Propagation inside {fn_label}",
                f"Dangerous Sink ({grp.file_path}:{sink_line}): {sink_expr}",
            ]

            traces.append(
                InvestigationTrace(
                    claim_id=f"inv-{idx}",
                    file_path=grp.file_path,
                    vuln_type=grp.vuln_type,
                    source_line=source_line,
                    sink_line=sink_line,
                    line_start=min(source_line, sink_line),
                    line_end=max(grp.line_end, sink_line),
                    source_expr=source_expr,
                    sink_expr=sink_expr,
                    related_functions=related_funcs,
                    attack_path=attack_path,
                    evidence=ev_list
                    or [{"kind": "source_line", "file_path": grp.file_path, "line": sink_line}],
                    confidence=grp.confidence,
                )
            )

        # Also inspect anomaly-flagged files that had no static group
        traced_files = {t.file_path for t in traces}
        for rep in ctx.anomaly_reports:
            if not isinstance(rep, dict) or not rep.get("is_anomalous"):
                continue
            fp = str(rep.get("file_path") or "")
            if not fp or fp in traced_files or fp not in ctx.sanitized_files:
                continue
            ev_lines = [
                int(ev["line_start"])
                for ev in rep.get("evidence", [])
                if isinstance(ev, dict) and isinstance(ev.get("line_start"), int)
            ]
            line_no = min(ev_lines) if ev_lines else 1
            traces.append(
                InvestigationTrace(
                    claim_id=f"inv-anom-{len(traces) + 1}",
                    file_path=fp,
                    vuln_type="anomalous_code",
                    source_line=line_no,
                    sink_line=line_no,
                    line_start=line_no,
                    line_end=max(ev_lines) if ev_lines else line_no,
                    source_expr="ml_anomaly_indicator",
                    sink_expr=str((rep.get("suspicious_indicators") or [{}])[0].get("feature", "anomaly")),
                    related_functions=[],
                    attack_path=[f"Anomalous pattern flagged at {fp}:{line_no} (requires investigation)"],
                    evidence=list(rep.get("evidence", [])) or [{"kind": "anomaly", "file_path": fp, "line": line_no}],
                    confidence=min(0.8, float(rep.get("anomaly_score") or 0.5)),
                )
            )

        report = InvestigationReport(traces=traces, notes=notes)
        return AgentMessage(
            sender=self.name.value,
            recipient=AgentName.ORCHESTRATOR.value,
            message_type="investigation_report",
            payload=report.model_dump(mode="json"),
            correlation_id=message.correlation_id,
        )
