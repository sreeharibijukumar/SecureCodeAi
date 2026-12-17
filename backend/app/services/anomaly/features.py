"""Deterministic source-code feature extraction for ML anomaly detection."""

from __future__ import annotations

import ast
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from app.utils.entropy import shannon_entropy, summarize_string_entropy

FEATURE_NAMES: tuple[str, ...] = (
    "byte_length",
    "line_count",
    "avg_line_length",
    "max_line_length",
    "blank_line_ratio",
    "comment_line_ratio",
    "function_count",
    "class_count",
    "max_nesting_depth",
    "branch_count",
    "cyclomatic_complexity_est",
    "ast_parse_failed",
    "suspicious_import_count",
    "dynamic_exec_count",
    "network_io_count",
    "filesystem_proc_count",
    "obfuscation_indicator_count",
    "file_entropy",
    "max_string_entropy",
    "mean_string_entropy",
    "high_entropy_literal_count",
    "non_ascii_ratio",
)

_SUSPICIOUS_PY_MODULES: frozenset[str] = frozenset(
    {
        "subprocess",
        "ctypes",
        "socket",
        "pickle",
        "cPickle",
        "marshal",
        "importlib",
        "pty",
        "shutil",
        "os",
        "urllib",
        "requests",
        "httpx",
        "http",
        "ftplib",
        "telnetlib",
        "paramiko",
        "tempfile",
        "zlib",
        "base64",
        "codecs",
        "webbrowser",
    }
)

_DYNAMIC_EXEC_NAMES: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr", "globals", "locals"}
)

_DYNAMIC_EXEC_ATTRS: frozenset[str] = frozenset(
    {"import_module", "loads", "load", "runInNewContext", "runInThisContext"}
)

_NETWORK_ATTRS: frozenset[str] = frozenset(
    {"urlopen", "urlretrieve", "Request", "connect", "create_connection", "get", "post", "put", "delete", "fetch"}
)

_NETWORK_RECEIVERS: frozenset[str] = frozenset({"socket", "urllib", "requests", "httpx", "http", "aiohttp"})

_FS_PROC_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("os", "remove"),
        ("os", "unlink"),
        ("os", "chmod"),
        ("os", "execl"),
        ("os", "execv"),
        ("os", "execve"),
        ("os", "spawnl"),
        ("subprocess", "run"),
        ("subprocess", "Popen"),
        ("subprocess", "call"),
        ("subprocess", "check_output"),
        ("subprocess", "check_call"),
        ("shutil", "rmtree"),
    }
)

_OBFUSCATION_ATTRS: frozenset[str] = frozenset(
    {"b64decode", "b64encode", "decodebytes", "decompress", "fromhex", "decode"}
)

_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})")
_GENERIC_IMPORT_RE = re.compile(
    r"\b(?:require\s*\(\s*['\"](?:child_process|fs|net|http|https|vm|os)['\"]\)|"
    r"import\s+(?:java\.lang\.Runtime|java\.lang\.ProcessBuilder|java\.io\.ObjectInputStream|java\.net\.|javax\.script\.))\b"
)
_GENERIC_DYNAMIC_RE = re.compile(
    r"\b(?:eval|exec|Function|setTimeout|setInterval|Class\.forName|getRuntime\(\)\.exec|ScriptEngine)\s*\("
)
_GENERIC_NETWORK_RE = re.compile(
    r"\b(?:fetch|XMLHttpRequest|HttpURLConnection|Socket|ServerSocket|http\.request|https\.request)\b"
)
_GENERIC_FS_PROC_RE = re.compile(
    r"\b(?:execSync|spawnSync|spawn|ProcessBuilder|readFileSync|writeFileSync|unlinkSync|popen|system)\b"
)
_GENERIC_OBFUSCATION_RE = re.compile(r"\b(?:atob|btoa|unescape|fromCharCode|b64decode|decompress)\s*\(")
_GENERIC_FUNC_RE = re.compile(r"\b(?:function\s+\w+|def\s+\w+|public|private|protected)\b")
_GENERIC_CLASS_RE = re.compile(r"\bclass\s+[A-Za-z_]\w*")
_GENERIC_BRANCH_RE = re.compile(r"\b(?:if|else\s+if|elif|for|while|switch|case|catch|except)\b")


@dataclass(slots=True)
class FeatureExtractionResult:
    """Deterministic feature vector plus line-level evidence for one file."""

    file_path: str
    language: str | None
    features: dict[str, float]
    vector: list[float]
    evidence: list[dict[str, Any]] = field(default_factory=list)
    line_count: int = 0
    status: str = "ok"


def sanitize_feature_vector(features: Mapping[str, float | int | None]) -> list[float]:
    """Build an ordered, finite feature vector replacing missing/NaN/Inf with 0.0."""
    vector: list[float] = []
    for name in FEATURE_NAMES:
        raw = features.get(name, 0.0)
        if raw is None:
            vector.append(0.0)
            continue
        try:
            val = float(raw)
        except (TypeError, ValueError):
            vector.append(0.0)
            continue
        if not math.isfinite(val):
            val = 0.0
        vector.append(val)
    return vector


def _call_dotted_name(node: ast.AST) -> tuple[str | None, str | None]:
    if isinstance(node, ast.Name):
        return None, node.id
    if isinstance(node, ast.Attribute):
        root = node.value
        if isinstance(root, ast.Name):
            return root.id, node.attr
        return None, node.attr
    return None, None


def _python_ast_metrics(
    source: str, file_path: str
) -> tuple[dict[str, float], list[dict[str, Any]], bool]:
    """Extract Python AST structural and API indicators."""
    evidence: list[dict[str, Any]] = []
    metrics: dict[str, float] = {
        "function_count": 0.0,
        "class_count": 0.0,
        "max_nesting_depth": 0.0,
        "branch_count": 0.0,
        "suspicious_import_count": 0.0,
        "dynamic_exec_count": 0.0,
        "network_io_count": 0.0,
        "filesystem_proc_count": 0.0,
        "obfuscation_indicator_count": 0.0,
    }

    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        evidence.append(
            {
                "file": file_path,
                "line_start": exc.lineno or 1,
                "line_end": exc.lineno or 1,
                "indicator": "ast_parse_failed",
                "detail": "Python AST parsing failed due to syntax error or obfuscated structure",
            }
        )
        return metrics, evidence, True

    _CONTROL_NODES = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.With,
        ast.AsyncWith,
        ast.Try,
    )
    _BRANCH_NODES = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.IfExp,
    )

    def _visit(node: ast.AST, depth: int) -> None:
        next_depth = depth + 1 if isinstance(node, _CONTROL_NODES) else depth
        if next_depth > metrics["max_nesting_depth"]:
            metrics["max_nesting_depth"] = float(next_depth)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            metrics["function_count"] += 1.0
        elif isinstance(node, ast.ClassDef):
            metrics["class_count"] += 1.0

        if isinstance(node, _BRANCH_NODES):
            metrics["branch_count"] += 1.0

        line_no = getattr(node, "lineno", 1)

        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in _SUSPICIOUS_PY_MODULES:
                    metrics["suspicious_import_count"] += 1.0
                    evidence.append(
                        {
                            "file": file_path,
                            "line_start": line_no,
                            "line_end": line_no,
                            "indicator": "suspicious_import",
                            "detail": f"Imports system/network/serialization module '{alias.name}'",
                        }
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0]
            if root_mod in _SUSPICIOUS_PY_MODULES:
                metrics["suspicious_import_count"] += 1.0
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": line_no,
                        "line_end": line_no,
                        "indicator": "suspicious_import",
                        "detail": f"Imports from sensitive module '{node.module}'",
                    }
                )
        elif isinstance(node, ast.Call):
            receiver, attr = _call_dotted_name(node.func)
            if receiver is None and attr in _DYNAMIC_EXEC_NAMES:
                metrics["dynamic_exec_count"] += 1.0
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": line_no,
                        "line_end": line_no,
                        "indicator": "dynamic_execution",
                        "detail": f"Dynamic execution or reflection call '{attr}()'",
                    }
                )
            elif attr in _DYNAMIC_EXEC_ATTRS:
                metrics["dynamic_exec_count"] += 1.0
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": line_no,
                        "line_end": line_no,
                        "indicator": "dynamic_execution",
                        "detail": f"Dynamic call '{receiver + '.' if receiver else ''}{attr}()'",
                    }
                )

            if receiver in _NETWORK_RECEIVERS or (receiver and attr in _NETWORK_ATTRS and receiver in _NETWORK_RECEIVERS):
                metrics["network_io_count"] += 1.0
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": line_no,
                        "line_end": line_no,
                        "indicator": "network_io",
                        "detail": f"Network I/O call '{receiver}.{attr}()'",
                    }
                )

            if receiver and (receiver, attr or "") in _FS_PROC_CALLS:
                metrics["filesystem_proc_count"] += 1.0
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": line_no,
                        "line_end": line_no,
                        "indicator": "filesystem_or_process",
                        "detail": f"Process or filesystem call '{receiver}.{attr}()'",
                    }
                )
            elif receiver is None and attr == "open":
                metrics["filesystem_proc_count"] += 1.0

            if attr in _OBFUSCATION_ATTRS or (receiver is None and attr == "chr"):
                metrics["obfuscation_indicator_count"] += 1.0
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": line_no,
                        "line_end": line_no,
                        "indicator": "obfuscation_pattern",
                        "detail": f"Encoding/decoding call '{attr}()'",
                    }
                )

        for child in ast.iter_child_nodes(node):
            _visit(child, next_depth)

    _visit(tree, 0)
    return metrics, evidence, False


def _generic_code_metrics(
    source: str, file_path: str
) -> tuple[dict[str, float], list[dict[str, Any]], bool]:
    """Extract structural and risky API features for JS, Java, and non-Python files."""
    evidence: list[dict[str, Any]] = []
    metrics: dict[str, float] = {
        "function_count": float(len(_GENERIC_FUNC_RE.findall(source))),
        "class_count": float(len(_GENERIC_CLASS_RE.findall(source))),
        "max_nesting_depth": 0.0,
        "branch_count": float(len(_GENERIC_BRANCH_RE.findall(source))),
        "suspicious_import_count": 0.0,
        "dynamic_exec_count": 0.0,
        "network_io_count": 0.0,
        "filesystem_proc_count": 0.0,
        "obfuscation_indicator_count": 0.0,
    }

    brace_depth = 0
    max_depth = 0
    for ch in source:
        if ch == "{":
            brace_depth += 1
            if brace_depth > max_depth:
                max_depth = brace_depth
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
    metrics["max_nesting_depth"] = float(max_depth)
    parse_failed = brace_depth != 0

    for line_no, line in enumerate(source.splitlines(), start=1):
        if _GENERIC_IMPORT_RE.search(line):
            metrics["suspicious_import_count"] += 1.0
            evidence.append(
                {
                    "file": file_path,
                    "line_start": line_no,
                    "line_end": line_no,
                    "indicator": "suspicious_import",
                    "detail": "Imports system, process, or serialization library",
                }
            )
        if _GENERIC_DYNAMIC_RE.search(line):
            metrics["dynamic_exec_count"] += 1.0
            evidence.append(
                {
                    "file": file_path,
                    "line_start": line_no,
                    "line_end": line_no,
                    "indicator": "dynamic_execution",
                    "detail": "Dynamic execution or reflection API usage",
                }
            )
        if _GENERIC_NETWORK_RE.search(line):
            metrics["network_io_count"] += 1.0
            evidence.append(
                {
                    "file": file_path,
                    "line_start": line_no,
                    "line_end": line_no,
                    "indicator": "network_io",
                    "detail": "Network request or socket usage",
                }
            )
        if _GENERIC_FS_PROC_RE.search(line):
            metrics["filesystem_proc_count"] += 1.0
            evidence.append(
                {
                    "file": file_path,
                    "line_start": line_no,
                    "line_end": line_no,
                    "indicator": "filesystem_or_process",
                    "detail": "Process execution or filesystem operation",
                }
            )
        if _GENERIC_OBFUSCATION_RE.search(line):
            metrics["obfuscation_indicator_count"] += 1.0
            evidence.append(
                {
                    "file": file_path,
                    "line_start": line_no,
                    "line_end": line_no,
                    "indicator": "obfuscation_pattern",
                    "detail": "Decoding or obfuscation-style helper usage",
                }
            )

    return metrics, evidence, parse_failed


def extract_features(
    source: str | None,
    *,
    file_path: str = "unknown",
    language: str | None = None,
) -> FeatureExtractionResult:
    """Deterministically extract anomaly-detection features from sanitized source text.

    Safely handles ``None``, empty strings, and syntactically malformed code.
    """
    if source is None or not isinstance(source, str) or not source.strip():
        empty_features = {name: 0.0 for name in FEATURE_NAMES}
        return FeatureExtractionResult(
            file_path=file_path,
            language=language,
            features=empty_features,
            vector=sanitize_feature_vector(empty_features),
            evidence=[],
            line_count=0,
            status="empty",
        )

    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    line_count = len(lines)
    byte_length = float(len(normalized.encode("utf-8", errors="replace")))
    line_lengths = [len(ln) for ln in lines]
    avg_line_length = sum(line_lengths) / max(1, line_count)
    max_line_length = float(max(line_lengths))

    blank_lines = sum(1 for ln in lines if not ln.strip())
    comment_lines = sum(
        1 for ln in lines if ln.lstrip().startswith(("#", "//", "/*", "*"))
    )
    blank_line_ratio = blank_lines / max(1, line_count)
    comment_line_ratio = comment_lines / max(1, line_count)

    lang = (language or "").lower()
    if lang == "python" or file_path.endswith((".py", ".pyw")):
        lang_metrics, evidence, parse_failed = _python_ast_metrics(normalized, file_path)
    else:
        lang_metrics, evidence, parse_failed = _generic_code_metrics(normalized, file_path)

    hex_escapes = len(_HEX_ESCAPE_RE.findall(normalized))
    if hex_escapes >= 4:
        lang_metrics["obfuscation_indicator_count"] += float(hex_escapes // 4)
        evidence.append(
            {
                "file": file_path,
                "line_start": 1,
                "line_end": min(line_count, 5),
                "indicator": "hex_escape_density",
                "detail": f"Contains {hex_escapes} hex/unicode escape sequences",
            }
        )

    if max_line_length >= 300:
        for idx, ln in enumerate(lines, start=1):
            if len(ln) >= 300:
                evidence.append(
                    {
                        "file": file_path,
                        "line_start": idx,
                        "line_end": idx,
                        "indicator": "long_line",
                        "detail": f"Unusually long line ({len(ln)} chars)",
                    }
                )
                break

    entropy_stats = summarize_string_entropy(normalized)
    file_ent = shannon_entropy(normalized)
    non_ascii_count = sum(1 for ch in normalized if ord(ch) > 127)
    non_ascii_ratio = non_ascii_count / max(1, len(normalized))

    features: dict[str, float] = {
        "byte_length": byte_length,
        "line_count": float(line_count),
        "avg_line_length": round(avg_line_length, 4),
        "max_line_length": max_line_length,
        "blank_line_ratio": round(blank_line_ratio, 6),
        "comment_line_ratio": round(comment_line_ratio, 6),
        "function_count": lang_metrics["function_count"],
        "class_count": lang_metrics["class_count"],
        "max_nesting_depth": lang_metrics["max_nesting_depth"],
        "branch_count": lang_metrics["branch_count"],
        "cyclomatic_complexity_est": 1.0 + lang_metrics["branch_count"],
        "ast_parse_failed": 1.0 if parse_failed else 0.0,
        "suspicious_import_count": lang_metrics["suspicious_import_count"],
        "dynamic_exec_count": lang_metrics["dynamic_exec_count"],
        "network_io_count": lang_metrics["network_io_count"],
        "filesystem_proc_count": lang_metrics["filesystem_proc_count"],
        "obfuscation_indicator_count": lang_metrics["obfuscation_indicator_count"],
        "file_entropy": round(file_ent, 6),
        "max_string_entropy": entropy_stats["max_string_entropy"],
        "mean_string_entropy": entropy_stats["mean_string_entropy"],
        "high_entropy_literal_count": entropy_stats["high_entropy_literal_count"],
        "non_ascii_ratio": round(non_ascii_ratio, 6),
    }

    # Deduplicate evidence entries deterministically
    unique_evidence: list[dict[str, Any]] = []
    seen_ev: set[tuple[Any, ...]] = set()
    for ev in evidence:
        key = (ev["file"], ev["line_start"], ev["indicator"], ev["detail"])
        if key not in seen_ev:
            seen_ev.add(key)
            unique_evidence.append(ev)

    return FeatureExtractionResult(
        file_path=file_path,
        language=language,
        features=features,
        vector=sanitize_feature_vector(features),
        evidence=unique_evidence[:25],
        line_count=line_count,
        status="malformed" if parse_failed else "ok",
    )
