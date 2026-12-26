"""Orchestrates static detection engines across Python, Java, and JavaScript sources."""

from __future__ import annotations

import logging
from pathlib import Path

from app.services.detection.pattern_rules import analyze_patterns
from app.services.detection.python_analyzer import analyze_python
from app.services.detection.secret_rules import scan_secrets
from app.services.detection.semgrep_runner import run_semgrep
from app.services.detection.types import DetectionResult, RawFinding, SourceFile

logger = logging.getLogger(__name__)


def run_detection(
    sources: list[SourceFile],
    *,
    workspace_dir: Path | None = None,
    use_semgrep: bool = True,
) -> DetectionResult:
    """Run all configured static detection engines on ``sources``.

    Never executes uploaded source code.
    """
    findings: list[RawFinding] = []
    engines_used: list[str] = []
    notes: list[str] = []
    partial = False

    has_python = False
    has_pattern_lang = False

    for src in sources:
        lang = (src.language or "").lower()
        try:
            findings.extend(scan_secrets(src))
        except Exception:
            partial = True
            logger.exception("Secret rule scan failed for %s", src.path)
            notes.append(f"Secret detection encountered an error on {src.path}.")

        if lang == "python":
            has_python = True
            try:
                findings.extend(analyze_python(src))
            except Exception:
                partial = True
                logger.exception("Python AST analysis failed for %s", src.path)
                notes.append(f"Python AST analysis encountered an error on {src.path}.")
        elif lang in {"java", "javascript"}:
            has_pattern_lang = True
            try:
                pat_findings, pat_notes = analyze_patterns(src)
                findings.extend(pat_findings)
                notes.extend(pat_notes)
            except Exception:
                partial = True
                logger.exception("Pattern rule analysis failed for %s", src.path)
                notes.append(f"Pattern analysis encountered an error on {src.path}.")

    if sources:
        engines_used.append("secret_rules")
    if has_python:
        engines_used.append("python_ast")
    if has_pattern_lang:
        engines_used.append("pattern_rules")

    if use_semgrep and workspace_dir is not None:
        sg_findings, sg_ran, sg_notes = run_semgrep(workspace_dir, enabled=use_semgrep)
        findings.extend(sg_findings)
        notes.extend(sg_notes)
        if sg_ran:
            engines_used.append("semgrep")
    elif not use_semgrep:
        notes.append("Semgrep was disabled for this scan.")

    return DetectionResult(
        findings=findings,
        engines_used=engines_used,
        notes=notes,
        partial=partial,
    )
