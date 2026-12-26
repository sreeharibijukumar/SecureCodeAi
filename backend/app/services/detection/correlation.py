"""Correlation, deduplication, severity resolution, and fingerprinting of findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.enums import DetectionSource
from app.services.detection.severity import classify_severity, max_severity, parse_severity
from app.services.detection.standards import CATALOG, normalize_vuln_type
from app.services.detection.types import RawFinding
from app.utils.hashing import short_hash

LINE_MERGE_TOLERANCE = 2


@dataclass(slots=True)
class CorrelatedFinding:
    """Merged finding matching the contract consumed by ``findings_store.py``."""

    file_path: str
    vuln_type: str
    line_start: int
    line_end: int
    severity: str
    confidence: float
    sources: list[str]
    detection_source: str  # SAST | AST | LLM | Hybrid
    rule_ids: list[str]
    evidence: list[dict[str, Any]]
    message: str
    needs_review: bool = False
    fingerprint: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)


def _compute_detection_source(sources: list[str], raw_det_sources: set[str]) -> str:
    """Map contributing engines strictly to ``DetectionSource`` enum values."""
    has_llm = any(s.startswith("llm:") or s == "llm" for s in sources) or DetectionSource.LLM.value in raw_det_sources
    has_ast = any("ast" in s for s in sources) or DetectionSource.AST.value in raw_det_sources
    has_sast = (
        any(s in {"pattern_rules", "secret_rules", "semgrep"} for s in sources)
        or DetectionSource.SAST.value in raw_det_sources
    )

    kinds = sum([has_llm, has_ast, has_sast])
    if kinds >= 2:
        return DetectionSource.HYBRID.value
    if has_llm:
        return DetectionSource.LLM.value
    if has_ast:
        return DetectionSource.AST.value
    return DetectionSource.SAST.value


def _compute_fingerprint(
    file_path: str,
    vuln_type: str,
    line_start: int,
    original_texts: dict[str, str] | None,
) -> str:
    """Generate a deterministic 32-hex-char fingerprint for deduplication and re-verification."""
    line_sig = ""
    if original_texts and file_path in original_texts:
        lines = original_texts[file_path].splitlines()
        if 0 < line_start <= len(lines):
            # Include line text only inside a SHA-256 digest (never stored raw for secrets).
            line_sig = lines[line_start - 1].strip()[:120]
    return short_hash(file_path, vuln_type, str(line_start), line_sig, length=32)


def _overlaps(a: RawFinding, b_start: int, b_end: int) -> bool:
    return a.line_start <= b_end + LINE_MERGE_TOLERANCE and a.line_end >= b_start - LINE_MERGE_TOLERANCE


def _can_merge(item: RawFinding, c_start: int, c_end: int, members: list[RawFinding]) -> bool:
    if not _overlaps(item, c_start, c_end):
        return False
    # Always merge agreeing findings from different engines within LINE_MERGE_TOLERANCE.
    member_sources = {m.source for m in members}
    if item.source not in member_sources:
        return True
    # Within the same engine, only merge exact-line hits or identical rule_ids.
    return any(m.line_start == item.line_start or (m.rule_id and m.rule_id == item.rule_id) for m in members)


def correlate(
    raw_findings: list[RawFinding],
    original_texts: dict[str, str] | None = None,
) -> list[CorrelatedFinding]:
    """Deduplicate and correlate raw findings from multiple detection engines.

    - Findings with the same ``(file_path, vuln_type)`` within ``LINE_MERGE_TOLERANCE``
      lines are merged into one ``CorrelatedFinding``.
    - Multi-engine agreement boosts confidence and marks ``detection_source = "Hybrid"``.
    - LLM-only findings are preserved with ``needs_review = True``.
    - Deterministic severity is computed from fixed rules; any LLM-suggested severity
      is stored in ``attrs["llm_severity"]`` without overriding rule severity.
    """
    normalized_items: list[tuple[str, RawFinding]] = []
    for raw in raw_findings:
        vtype = normalize_vuln_type(raw.vuln_type)
        if vtype is None or vtype not in CATALOG:
            continue
        normalized_items.append((vtype, raw))

    normalized_items.sort(key=lambda pair: (pair[1].file_path, pair[0], pair[1].line_start, pair[1].line_end))

    clusters: list[tuple[str, str, int, int, list[RawFinding]]] = []
    for vtype, item in normalized_items:
        merged = False
        for idx, (c_path, c_type, c_start, c_end, members) in enumerate(clusters):
            if c_path == item.file_path and c_type == vtype and _can_merge(item, c_start, c_end, members):
                members.append(item)
                clusters[idx] = (
                    c_path,
                    c_type,
                    min(c_start, item.line_start),
                    max(c_end, item.line_end),
                    members,
                )
                merged = True
                break
        if not merged:
            clusters.append((item.file_path, vtype, item.line_start, item.line_end, [item]))

    results: list[CorrelatedFinding] = []
    for file_path, vtype, line_start, line_end, members in clusters:
        sources: list[str] = []
        rule_ids: list[str] = []
        evidence: list[dict[str, Any]] = []
        raw_det_sources: set[str] = set()
        merged_attrs: dict[str, Any] = {}
        has_taint = False
        sink_tag: str | None = None
        secret_type: str | None = None
        llm_severities: list[str] = []
        static_hints: list[str] = []
        messages: list[str] = []
        max_conf = 0.0

        for m in members:
            if m.source and m.source not in sources:
                sources.append(m.source)
            if m.rule_id and m.rule_id not in rule_ids:
                rule_ids.append(m.rule_id)
            raw_det_sources.add(m.detection_source)
            for ev in m.evidence:
                if ev not in evidence:
                    evidence.append(dict(ev))
            if m.message and m.message not in messages:
                messages.append(m.message)
            max_conf = max(max_conf, m.confidence)
            if m.attrs.get("has_taint_flow"):
                has_taint = True
            if m.attrs.get("sink_tag"):
                sink_tag = str(m.attrs["sink_tag"])
            if m.attrs.get("secret_type"):
                secret_type = str(m.attrs["secret_type"])
            if m.source.startswith("llm:") or m.detection_source == DetectionSource.LLM.value:
                if m.severity_hint:
                    llm_severities.append(m.severity_hint)
            elif m.severity_hint:
                static_hints.append(m.severity_hint)
            for k, v in m.attrs.items():
                if k not in merged_attrs:
                    merged_attrs[k] = v

        # Boost confidence slightly when independent engines agree
        distinct_engines = len(sources)
        confidence = min(0.99, round(max_conf + (0.07 * max(0, distinct_engines - 1)), 2))

        det_source = _compute_detection_source(sources, raw_det_sources)
        rule_severity = classify_severity(
            vtype,
            confidence=confidence,
            has_taint_flow=has_taint,
            sink_tag=sink_tag,
            secret_type=secret_type,
        )
        # Allow static rule hints to elevate (never lower) deterministic severity
        if static_hints:
            parsed_hints = [p for p in (parse_severity(h) for h in static_hints) if p is not None]
            if parsed_hints:
                rule_severity = max_severity([rule_severity, *parsed_hints])

        if llm_severities:
            merged_attrs["llm_severity"] = llm_severities[0]

        needs_review = det_source == DetectionSource.LLM.value or confidence < 0.65
        fingerprint = _compute_fingerprint(file_path, vtype, line_start, original_texts)

        results.append(
            CorrelatedFinding(
                file_path=file_path,
                vuln_type=vtype,
                line_start=line_start,
                line_end=line_end,
                severity=rule_severity.value,
                confidence=confidence,
                sources=sources,
                detection_source=det_source,
                rule_ids=rule_ids,
                evidence=evidence,
                message="; ".join(messages[:2]),
                needs_review=needs_review,
                fingerprint=fingerprint,
                attrs=merged_attrs,
            )
        )

    return results
