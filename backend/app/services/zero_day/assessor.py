"""Evidence-based zero-day candidate assessment over static, AST, data-flow, and anomaly signals.

Safety invariant:
    This module NEVER labels any finding or anomaly as a confirmed zero-day.
    At most, converging multi-signal evidence produces ``Potential zero-day candidate``
    with mandatory human review.
"""

from __future__ import annotations

import ast
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.services.detection.correlation import CorrelatedFinding
from app.services.detection.types import RawFinding

_ASSESSMENT_DISCLAIMER = (
    "Zero-day assessment is heuristic and prioritizes triage. A 'Potential zero-day candidate' "
    "indicates unusual converging behavior without a known signature and is NEVER a confirmed zero-day. "
    "Manual security verification is required."
)

_NOVEL_SINK_CALLS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "importlib.import_module",
        "getattr",
        "setattr",
        "ctypes.CDLL",
        "ctypes.windll",
        "socket.socket",
        "subprocess.Popen",
        "os.system",
    }
)


class ZeroDayClassification(StrEnum):
    KNOWN_VULNERABILITY = "Known vulnerability"
    SUSPICIOUS_ANOMALY = "Suspicious anomaly"
    POTENTIAL_ZERO_DAY_CANDIDATE = "Potential zero-day candidate"
    INSUFFICIENT_EVIDENCE = "Insufficient evidence"
    HUMAN_REVIEW_REQUIRED = "Human review required"


class ZeroDayAssessment(BaseModel):
    """Structured zero-day assessment output for one file or finding cluster."""

    file_path: str
    classification: ZeroDayClassification
    confidence: float = Field(ge=0.0, le=1.0)
    is_confirmed_zero_day: bool = False
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    source_locations: list[dict[str, Any]] = Field(default_factory=list)
    explanation: str
    recommended_steps: list[str] = Field(default_factory=list)
    requires_human_review: bool = True
    disclaimer: str = _ASSESSMENT_DISCLAIMER

    @field_validator("is_confirmed_zero_day")
    @classmethod
    def _never_confirmed(cls, value: bool) -> bool:
        # Hard invariant: automated assessment can never claim a confirmed zero-day.
        if value:
            raise ValueError("ZeroDayAssessment cannot claim a confirmed zero-day.")
        return False


def _dotted_call_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _inspect_python_ast_signals(source_text: str, file_path: str) -> dict[str, Any]:
    """Inspect sanitized Python AST for dynamic execution, reflection, and untrusted flow."""
    if not source_text or not source_text.strip():
        return {"parse_failed": False, "signals": [], "has_data_flow": False}

    try:
        tree = ast.parse(source_text, filename=file_path)
    except SyntaxError as exc:
        return {
            "parse_failed": True,
            "parse_error_line": exc.lineno or 1,
            "signals": [
                {
                    "kind": "ast_anomaly",
                    "indicator": "ast_parse_failed",
                    "file_path": file_path,
                    "line_start": exc.lineno or 1,
                    "line_end": exc.lineno or 1,
                    "detail": "Python AST parsing failed (syntax error or heavily obfuscated code).",
                }
            ],
            "has_data_flow": False,
        }

    signals: list[dict[str, Any]] = []
    has_data_flow = False

    # Collect parameter names and tainted variables inside each function
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            param_names = {a.arg for a in node.args.args if a.arg not in {"self", "cls"}}
            local_tainted = set(param_names)
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call):
                    call_name = _dotted_call_name(sub.value.func)
                    if any(s in call_name for s in ("request.", "input", "getenv", "recv", "read")):
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                local_tainted.add(tgt.id)
                if isinstance(sub, ast.Call):
                    call_name = _dotted_call_name(sub.func)
                    if call_name in _NOVEL_SINK_CALLS or call_name.endswith((".loads", ".decode", ".exec", ".eval")):
                        arg_names = {n.id for arg in sub.args for n in ast.walk(arg) if isinstance(n, ast.Name)}
                        flows_from_input = bool(arg_names & local_tainted)
                        if flows_from_input:
                            has_data_flow = True
                        signals.append(
                            {
                                "kind": "ast_sink",
                                "indicator": call_name,
                                "file_path": file_path,
                                "line_start": sub.lineno,
                                "line_end": getattr(sub, "end_lineno", None) or sub.lineno,
                                "has_data_flow": flows_from_input,
                                "detail": (
                                    f"Call to '{call_name}' receives function/request input in '{node.name}()'."
                                    if flows_from_input
                                    else f"Call to sensitive primitive '{call_name}' in '{node.name}()'."
                                ),
                            }
                        )

    return {"parse_failed": False, "signals": signals, "has_data_flow": has_data_flow}


def _normalize_finding(item: CorrelatedFinding | RawFinding | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, CorrelatedFinding):
        return {
            "file_path": item.file_path,
            "vuln_type": item.vuln_type,
            "line_start": item.line_start,
            "line_end": item.line_end,
            "severity": item.severity,
            "confidence": item.confidence,
            "sources": list(item.sources),
            "detection_source": item.detection_source,
            "rule_ids": list(item.rule_ids),
            "evidence": list(item.evidence),
            "needs_review": item.needs_review,
            "attrs": dict(item.attrs),
        }
    if isinstance(item, RawFinding):
        return {
            "file_path": item.file_path,
            "vuln_type": item.vuln_type,
            "line_start": item.line_start,
            "line_end": item.line_end,
            "severity": item.severity_hint or "Medium",
            "confidence": item.confidence,
            "sources": [item.source],
            "detection_source": item.detection_source,
            "rule_ids": [item.rule_id] if item.rule_id else [],
            "evidence": list(item.evidence),
            "needs_review": False,
            "attrs": dict(item.attrs),
        }
    return dict(item)


def _normalize_anomaly(anomaly: Any) -> dict[str, Any] | None:
    if anomaly is None:
        return None
    if isinstance(anomaly, dict):
        return anomaly
    if hasattr(anomaly, "to_dict") and callable(anomaly.to_dict):
        return anomaly.to_dict()
    return {
        "file_path": getattr(anomaly, "file_path", ""),
        "anomaly_score": float(getattr(anomaly, "anomaly_score", 0.0)),
        "is_anomalous": bool(getattr(anomaly, "is_anomalous", False)),
        "risk_classification": str(getattr(anomaly, "risk_classification", "normal")),
        "suspicious_indicators": list(getattr(anomaly, "suspicious_indicators", [])),
        "evidence": list(getattr(anomaly, "evidence", [])),
        "status": str(getattr(anomaly, "status", "completed")),
        "explanation": str(getattr(anomaly, "explanation", "")),
    }


def _collect_locations(
    file_path: str,
    findings: list[dict[str, Any]],
    ast_signals: list[dict[str, Any]],
    anomaly: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    locations: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()

    def _add(fp: str, ls: int, le: int, reason: str) -> None:
        ls_i = max(1, int(ls))
        le_i = max(ls_i, int(le))
        key = (fp, ls_i, le_i)
        if key not in seen:
            seen.add(key)
            locations.append({"file_path": fp, "line_start": ls_i, "line_end": le_i, "reason": reason})

    for f in findings:
        _add(f.get("file_path", file_path), f.get("line_start", 1), f.get("line_end", 1), str(f.get("vuln_type", "finding")))
    for sig in ast_signals:
        _add(sig.get("file_path", file_path), sig.get("line_start", 1), sig.get("line_end", 1), str(sig.get("indicator", "ast")))
    if anomaly:
        for ev in anomaly.get("evidence", []):
            if isinstance(ev, dict) and isinstance(ev.get("line_start"), int):
                _add(
                    str(ev.get("file") or file_path),
                    ev["line_start"],
                    int(ev.get("line_end") or ev["line_start"]),
                    str(ev.get("indicator", "anomaly")),
                )
    return locations


def assess_file(
    *,
    file_path: str,
    language: str | None = None,
    sanitized_text: str = "",
    findings: list[CorrelatedFinding | RawFinding | dict[str, Any]] | None = None,
    anomaly_report: Any = None,
    data_flow_evidence: list[dict[str, Any]] | None = None,
) -> ZeroDayAssessment:
    """Assess a single sanitized file for known vs. anomalous vs. potential zero-day candidate status."""
    norm_findings = [
        _normalize_finding(f) for f in (findings or []) if _normalize_finding(f).get("file_path", file_path) == file_path
    ]
    anomaly = _normalize_anomaly(anomaly_report)

    lang = (language or "").lower()
    is_python = lang == "python" or file_path.endswith((".py", ".pyw"))
    ast_info = _inspect_python_ast_signals(sanitized_text, file_path) if is_python else {
        "parse_failed": False,
        "signals": [],
        "has_data_flow": False,
    }

    ast_signals: list[dict[str, Any]] = list(ast_info["signals"])
    extra_flow = list(data_flow_evidence or [])

    # Detect taint/data-flow evidence across static findings, AST, or caller-supplied traces.
    finding_has_taint = any(
        f.get("attrs", {}).get("has_taint_flow")
        or any(isinstance(ev, dict) and ev.get("kind") == "taint_flow" for ev in f.get("evidence", []))
        for f in norm_findings
    )
    has_data_flow = bool(finding_has_taint or ast_info["has_data_flow"] or extra_flow)

    # Gather combined evidence items (never storing raw secrets).
    evidence: list[dict[str, Any]] = []
    for f in norm_findings:
        evidence.append(
            {
                "source": "static_detection",
                "vuln_type": f.get("vuln_type"),
                "rule_ids": f.get("rule_ids", []),
                "confidence": f.get("confidence", 0.0),
                "line_start": f.get("line_start", 1),
            }
        )
    evidence.extend(ast_signals)
    evidence.extend(extra_flow)
    if anomaly is not None:
        evidence.append(
            {
                "source": "anomaly_model",
                "anomaly_score": anomaly.get("anomaly_score", 0.0),
                "is_anomalous": anomaly.get("is_anomalous", False),
                "risk_classification": anomaly.get("risk_classification", "normal"),
                "status": anomaly.get("status", "completed"),
                "indicators": [
                    ind.get("feature")
                    for ind in anomaly.get("suspicious_indicators", [])[:4]
                    if isinstance(ind, dict)
                ],
            }
        )

    locations = _collect_locations(file_path, norm_findings, ast_signals, anomaly)

    # Evaluate static finding strength
    strong_known = [
        f for f in norm_findings
        if float(f.get("confidence", 0.0)) >= 0.70 and not f.get("needs_review", False)
    ]
    uncertain_findings = [
        f for f in norm_findings if f not in strong_known
    ]

    is_anomalous = bool(anomaly and anomaly.get("is_anomalous"))
    anomaly_score = float(anomaly.get("anomaly_score", 0.0)) if anomaly else 0.0
    anomaly_risk = str(anomaly.get("risk_classification", "normal")).lower() if anomaly else "normal"
    anomaly_status = str(anomaly.get("status", "completed")) if anomaly else "missing"
    anomaly_indicators = anomaly.get("suspicious_indicators", []) if anomaly else []

    # 1. Strong static / signature-backed match -> Known vulnerability
    if strong_known:
        top_conf = max(float(f.get("confidence", 0.75)) for f in strong_known)
        vuln_names = sorted({str(f.get("vuln_type", "unknown")) for f in strong_known})
        return ZeroDayAssessment(
            file_path=file_path,
            classification=ZeroDayClassification.KNOWN_VULNERABILITY,
            confidence=round(min(0.98, top_conf), 2),
            is_confirmed_zero_day=False,
            evidence=evidence,
            source_locations=locations,
            explanation=(
                f"Static and/or AST rules matched known vulnerability pattern(s): {', '.join(vuln_names)}."
            ),
            recommended_steps=[
                "Remediate the identified known vulnerability class using the standard fix guidance.",
                "Re-scan after patching to verify no regression was introduced.",
            ],
            requires_human_review=is_anomalous and anomaly_risk == "high",
        )

    # 2. Unrecognized anomaly + converging AST/data-flow evidence -> Potential zero-day candidate
    high_anomaly = is_anomalous and (anomaly_score >= 0.60 or anomaly_risk in {"high", "medium"})
    has_novel_ast = bool(ast_signals)
    if high_anomaly and (has_data_flow or has_novel_ast):
        # Confidence reflects converging signals, capped well below 1.0 since never confirmed.
        conf = min(0.84, round(0.45 + (0.20 * anomaly_score) + (0.15 if has_data_flow else 0.08), 2))
        return ZeroDayAssessment(
            file_path=file_path,
            classification=ZeroDayClassification.POTENTIAL_ZERO_DAY_CANDIDATE,
            confidence=conf,
            is_confirmed_zero_day=False,
            evidence=evidence,
            source_locations=locations,
            explanation=(
                f"Converging ML anomaly signal (score={anomaly_score:.2f}, risk={anomaly_risk}) and "
                f"{'data-flow/taint' if has_data_flow else 'AST'} sink behavior in '{file_path}' do not "
                "match a known static rule signature. Classified as a potential zero-day candidate "
                "for expert triage (not a confirmed zero-day)."
            ),
            recommended_steps=[
                "Trace whether untrusted external input can reach the flagged sink in a staging sandbox.",
                "Inspect dynamic execution, reflection, or obfuscation indicators at the cited lines.",
                "Have a security engineer confirm exploitability before issuing an advisory or patch.",
            ],
            requires_human_review=True,
        )

    # 3. Uncertain/conflicting static finding or parse failure with indicators -> Human review required
    if uncertain_findings or ast_info["parse_failed"]:
        base_conf = (
            max(float(f.get("confidence", 0.5)) for f in uncertain_findings)
            if uncertain_findings
            else 0.45
        )
        return ZeroDayAssessment(
            file_path=file_path,
            classification=ZeroDayClassification.HUMAN_REVIEW_REQUIRED,
            confidence=round(min(0.70, base_conf), 2),
            is_confirmed_zero_day=False,
            evidence=evidence,
            source_locations=locations,
            explanation=(
                f"Findings or AST parsing anomalies in '{file_path}' lack sufficient deterministic "
                "confirmation and require human security review."
            ),
            recommended_steps=[
                "Manually inspect the flagged lines and verify input validation or sanitization.",
                "Determine whether the code is reachable from untrusted entry points.",
            ],
            requires_human_review=True,
        )

    # 4. Anomaly alone or standalone AST dynamic primitive without converging data flow -> Suspicious anomaly
    if is_anomalous or (has_novel_ast and len(ast_signals) >= 1) or anomaly_indicators:
        conf = round(min(0.72, max(0.35, anomaly_score if is_anomalous else 0.45)), 2)
        return ZeroDayAssessment(
            file_path=file_path,
            classification=ZeroDayClassification.SUSPICIOUS_ANOMALY,
            confidence=conf,
            is_confirmed_zero_day=False,
            evidence=evidence,
            source_locations=locations,
            explanation=(
                f"Detected unusual behavioral or structural anomaly in '{file_path}' "
                f"(anomaly_score={anomaly_score:.2f}), without confirmed source-to-sink exploit flow."
            ),
            recommended_steps=[
                "Review the flagged unusual indicators and dynamic API calls for unintended behavior.",
                "Confirm whether the anomalous construct is benign complexity or unsafe code.",
            ],
            requires_human_review=True,
        )

    # 5. Insufficient evidence (no static hits, no AST risk, no anomaly or model skipped/unfitted)
    insufficient_reason = (
        f"Anomaly model status is '{anomaly_status}' and no static or AST risk indicators were observed."
        if anomaly_status in {"missing", "skipped", "insufficient_training_data"}
        else f"No static vulnerabilities, risky data flows, or statistical anomalies were detected in '{file_path}'."
    )
    return ZeroDayAssessment(
        file_path=file_path,
        classification=ZeroDayClassification.INSUFFICIENT_EVIDENCE,
        confidence=0.20 if anomaly_status in {"missing", "skipped", "insufficient_training_data"} else 0.15,
        is_confirmed_zero_day=False,
        evidence=evidence,
        source_locations=locations,
        explanation=insufficient_reason,
        recommended_steps=[
            "No immediate zero-day evidence found; expand test/dynamic coverage if higher assurance is needed."
        ],
        requires_human_review=False,
    )


def assess_scan(
    *,
    sanitized_files: dict[str, str],
    languages: dict[str, str | None] | None = None,
    findings: list[CorrelatedFinding | RawFinding | dict[str, Any]] | None = None,
    anomaly_reports: list[Any] | None = None,
    data_flow_by_file: dict[str, list[dict[str, Any]]] | None = None,
) -> list[ZeroDayAssessment]:
    """Run zero-day assessment across all sanitized files in a scan."""
    findings_by_file: dict[str, list[CorrelatedFinding | RawFinding | dict[str, Any]]] = {}
    for f in findings or []:
        fp = f.file_path if hasattr(f, "file_path") else str(f.get("file_path", ""))
        findings_by_file.setdefault(fp, []).append(f)

    anomaly_by_file: dict[str, Any] = {}
    for rep in anomaly_reports or []:
        fp = rep.file_path if hasattr(rep, "file_path") else str(rep.get("file_path", ""))
        if fp:
            anomaly_by_file[fp] = rep

    all_paths = sorted(set(sanitized_files) | set(findings_by_file) | set(anomaly_by_file))
    assessments: list[ZeroDayAssessment] = []
    for path in all_paths:
        assessments.append(
            assess_file(
                file_path=path,
                language=(languages or {}).get(path),
                sanitized_text=sanitized_files.get(path, ""),
                findings=findings_by_file.get(path, []),
                anomaly_report=anomaly_by_file.get(path),
                data_flow_evidence=(data_flow_by_file or {}).get(path, []),
            )
        )
    return assessments
