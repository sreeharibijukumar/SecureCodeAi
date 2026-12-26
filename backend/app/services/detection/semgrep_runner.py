"""Optional Semgrep runner integration.

The application never depends on Semgrep being installed. When unavailable or
disabled, ``run_semgrep`` returns an empty finding list with an informative note.
Uploaded source code is never executed.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.enums import DetectionSource
from app.services.detection.standards import normalize_vuln_type
from app.services.detection.types import RawFinding

logger = logging.getLogger(__name__)


def is_semgrep_available() -> bool:
    """Return True if the ``semgrep`` CLI binary is installed on PATH."""
    return shutil.which("semgrep") is not None


def _extract_vuln_type(item: dict[str, Any]) -> str | None:
    extra = item.get("extra") or {}
    meta = extra.get("metadata") or {}

    cwes = meta.get("cwe")
    if isinstance(cwes, str):
        cwes = [cwes]
    if isinstance(cwes, list):
        for cwe_entry in cwes:
            if not isinstance(cwe_entry, str):
                continue
            token = cwe_entry.split(":", 1)[0].strip()
            mapped = normalize_vuln_type(token)
            if mapped:
                return mapped

    check_id = str(item.get("check_id") or "").lower()
    keyword_map = (
        ("sql", "sql_injection"),
        ("sqli", "sql_injection"),
        ("xss", "xss"),
        ("cross-site-scripting", "xss"),
        ("command-injection", "command_injection"),
        ("cmd-injection", "command_injection"),
        ("subprocess", "command_injection"),
        ("path-traversal", "path_traversal"),
        ("hardcoded", "hardcoded_secret"),
        ("secret", "hardcoded_secret"),
        ("weak-hash", "weak_crypto"),
        ("md5", "weak_crypto"),
        ("sha1", "weak_crypto"),
        ("deserial", "insecure_deserialization"),
        ("pickle", "insecure_deserialization"),
        ("yaml-load", "insecure_deserialization"),
        ("ssrf", "ssrf"),
    )
    for keyword, vuln_type in keyword_map:
        if keyword in check_id:
            return vuln_type
    return None


def _relative_posix(raw_path: str, workspace_dir: Path) -> str:
    try:
        resolved = Path(raw_path).resolve()
        return resolved.relative_to(workspace_dir.resolve()).as_posix()
    except (ValueError, OSError):
        return raw_path.replace("\\", "/")


def parse_semgrep_json(payload: dict[str, Any], workspace_dir: Path) -> list[RawFinding]:
    """Convert raw Semgrep JSON output into ``RawFinding`` objects."""
    results = payload.get("results")
    if not isinstance(results, list):
        return []

    findings: list[RawFinding] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        vuln_type = _extract_vuln_type(item)
        if vuln_type is None:
            continue
        start = item.get("start") or {}
        end = item.get("end") or {}
        line_start = int(start.get("line") or 1)
        line_end = int(end.get("line") or line_start)
        extra = item.get("extra") or {}
        rule_id = str(item.get("check_id") or "semgrep")
        message = str(extra.get("message") or f"Semgrep rule {rule_id} matched")
        sev = str(extra.get("severity") or "").upper()
        severity_hint = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}.get(sev)
        rel_path = _relative_posix(str(item.get("path") or ""), workspace_dir)

        findings.append(
            RawFinding(
                file_path=rel_path,
                vuln_type=vuln_type,
                line_start=line_start,
                line_end=line_end,
                source="semgrep",
                detection_source=DetectionSource.SAST.value,
                rule_id=rule_id,
                message=message,
                confidence=0.82,
                severity_hint=severity_hint,
                evidence=[{"kind": "semgrep", "rule_id": rule_id, "line": line_start}],
            )
        )
    return findings


def run_semgrep(workspace_dir: Path | None, *, enabled: bool = True) -> tuple[list[RawFinding], bool, list[str]]:
    """Execute optional Semgrep scan on ``workspace_dir``.

    Returns ``(findings, ran, notes)``. Never raises if Semgrep is absent or fails.
    """
    mode = (settings.semgrep_enabled or "auto").lower()
    if not enabled or mode == "false":
        return [], False, ["Semgrep was disabled for this scan."]
    if workspace_dir is None or not Path(workspace_dir).exists():
        return [], False, []
    if not is_semgrep_available():
        note = "Semgrep is not installed; continuing with built-in static analyzers."
        if mode == "true":
            note = "Semgrep was explicitly enabled but is not installed; continuing with built-in analyzers."
        return [], False, [note]

    cmd = [
        "semgrep",
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--config",
        settings.semgrep_config,
        str(workspace_dir),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.semgrep_timeout_seconds,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Semgrep scan timed out after %ds", settings.semgrep_timeout_seconds)
        return [], False, [f"Semgrep timed out after {settings.semgrep_timeout_seconds}s."]
    except OSError as exc:
        logger.warning("Semgrep execution failed: %s", exc)
        return [], False, ["Semgrep could not be executed; continuing with built-in analyzers."]

    if not proc.stdout.strip():
        return [], True, ["Semgrep completed with no output."]
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        logger.warning("Semgrep returned invalid JSON")
        return [], False, ["Semgrep returned malformed JSON output."]

    findings = parse_semgrep_json(payload, Path(workspace_dir))
    return findings, True, [f"Semgrep reported {len(findings)} mapped finding(s)."]
