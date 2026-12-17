"""Conversion between correlated findings and database rows (and lightweight views).

Snippets are always cut from the *sanitized* text, so secrets never reach the database.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.core.enums import FindingStatus
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.detection.correlation import CorrelatedFinding
from app.services.detection.explanations import build_explanation, build_recommendation
from app.services.detection.severity import parse_severity
from app.services.detection.standards import CATALOG

SNIPPET_CONTEXT = 2
SNIPPET_MAX_LINES = 16
VERDICT_LINE_TOLERANCE = 2
FALSE_POSITIVE_CONFIDENCE_FACTOR = 0.6


@dataclass
class FindingView:
    """DB-independent view of a finding used for matching before/after a patch."""

    id: int | None
    file_path: str
    vuln_type: str
    line_start: int
    line_end: int
    fingerprint: str
    severity: str
    sources: list[str]
    status: str = FindingStatus.OPEN.value

    @property
    def has_static_evidence(self) -> bool:
        return any(not source.startswith("llm:") for source in self.sources)


def view_of(finding: Finding) -> FindingView:
    return FindingView(
        id=finding.id,
        file_path=finding.file_path,
        vuln_type=finding.vulnerability_type,
        line_start=finding.line_start,
        line_end=finding.line_end,
        fingerprint=finding.fingerprint,
        severity=finding.severity,
        sources=list(finding.sources or []),
        status=finding.status,
    )


def view_of_correlated(finding: CorrelatedFinding) -> FindingView:
    return FindingView(
        id=None,
        file_path=finding.file_path,
        vuln_type=finding.vuln_type,
        line_start=finding.line_start,
        line_end=finding.line_end,
        fingerprint=finding.fingerprint,
        severity=finding.severity,
        sources=list(finding.sources),
    )


def make_snippet(text: str, line_start: int, line_end: int) -> tuple[str, int]:
    lines = text.split("\n")
    first = max(1, line_start - SNIPPET_CONTEXT)
    last = min(len(lines), max(line_end, line_start) + SNIPPET_CONTEXT)
    if last - first + 1 > SNIPPET_MAX_LINES:
        last = first + SNIPPET_MAX_LINES - 1
    return "\n".join(lines[first - 1 : last]), first


def apply_verdicts(findings: list[CorrelatedFinding], verdicts: list[dict[str, Any]]) -> None:
    """Attach AI verdicts to correlated findings.

    ``false_positive`` lowers confidence and flags the finding for review, but never removes it:
    the research evaluation must be able to measure the AI's false-positive filtering.
    """
    for verdict in verdicts:
        for finding in findings:
            if (
                finding.file_path == verdict["file_path"]
                and finding.vuln_type == verdict["vuln_type"]
                and finding.line_start <= verdict["line_end"] + VERDICT_LINE_TOLERANCE
                and finding.line_end >= verdict["line_start"] - VERDICT_LINE_TOLERANCE
            ):
                finding.attrs["ai_verdict"] = verdict["verdict"]
                finding.attrs["ai_reason"] = verdict.get("reason", "")
                if verdict.get("suggested_severity"):
                    finding.attrs["ai_suggested_severity"] = verdict["suggested_severity"]
                if verdict["verdict"] == "false_positive" and not finding.attrs.get("fp_applied"):
                    finding.attrs["fp_applied"] = True
                    finding.confidence = round(finding.confidence * FALSE_POSITIVE_CONFIDENCE_FACTOR, 2)
                    finding.needs_review = True
                break


def row_from_correlated(scan_id: int, finding: CorrelatedFinding, sanitized_text: str, *, patch_id: int | None = None) -> Finding:
    vc = CATALOG[finding.vuln_type]
    snippet, snippet_start = make_snippet(sanitized_text, finding.line_start, finding.line_end)
    suggested = finding.attrs.get("ai_suggested_severity") or finding.attrs.get("llm_severity")
    parsed = parse_severity(suggested)
    return Finding(
        scan_id=scan_id,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        code_snippet=snippet,
        snippet_start=snippet_start,
        vulnerability_type=finding.vuln_type,
        title=vc.title,
        cwe=vc.cwe,
        owasp=vc.owasp,
        cert_in=vc.cert_in_reference(),
        severity=finding.severity,
        confidence=finding.confidence,
        sources=list(finding.sources),
        detection_source=finding.detection_source,
        rule_ids=list(finding.rule_ids),
        evidence=list(finding.evidence),
        explanation=build_explanation(
            finding.vuln_type, finding.file_path, finding.line_start, finding.line_end, finding.message
        ),
        recommendation=build_recommendation(finding.vuln_type),
        status=FindingStatus.OPEN.value,
        ai_verdict=finding.attrs.get("ai_verdict"),
        ai_suggested_severity=parsed.value if parsed else None,
        needs_review=finding.needs_review,
        fingerprint=finding.fingerprint,
        introduced_by_patch_id=patch_id,
    )


def persist_findings(
    db: Session, scan: Scan, findings: list[CorrelatedFinding], sanitized_texts: dict[str, str]
) -> list[Finding]:
    rows = [row_from_correlated(scan.id, f, sanitized_texts.get(f.file_path, "")) for f in findings]
    db.add_all(rows)
    db.flush()
    return rows


def update_row_location(row: Finding, finding: CorrelatedFinding, sanitized_text: str) -> None:
    """Refresh a persisted finding after a patch moved or rewrote its surrounding code."""
    snippet, snippet_start = make_snippet(sanitized_text, finding.line_start, finding.line_end)
    row.line_start, row.line_end = finding.line_start, finding.line_end
    row.code_snippet, row.snippet_start = snippet, snippet_start
    row.fingerprint = finding.fingerprint
    row.explanation = build_explanation(
        finding.vuln_type, finding.file_path, finding.line_start, finding.line_end, finding.message
    )