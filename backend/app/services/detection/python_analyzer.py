"""Python AST analyzer with intra-procedural source-to-sink taint tracking.

Statically inspects Python source code using ``ast`` without ever executing it.
Covers SQL injection, XSS, command injection, path traversal, weak cryptography,
insecure deserialization, and SSRF. (Hardcoded secrets are handled by
``secret_rules.py`` and can also be correlated with AST findings.)
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any

from app.core.enums import DetectionSource
from app.services.detection.types import RawFinding, SourceFile

_SQL_KEYWORDS_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|UNION|EXEC|EXECUTE)\b",
    re.IGNORECASE,
)

# Untrusted input source call names (suffix-matched on dotted call chains)
_TAINT_SOURCE_CALLS: frozenset[str] = frozenset(
    {
        "input",
        "request.args.get",
        "request.form.get",
        "request.values.get",
        "request.headers.get",
        "request.cookies.get",
        "request.get_json",
        "request.get_data",
        "request.json.get",
        "request.GET.get",
        "request.POST.get",
        "request.COOKIES.get",
        "request.HEADERS.get",
        "flask.request.args.get",
        "flask.request.form.get",
        "flask.request.get_json",
        "flask.request.values.get",
        "os.getenv",
        "os.environ.get",
        "sys.stdin.read",
        "sys.stdin.readline",
        "flask.request.data",
    }
)

_TAINT_SOURCE_ATTRS: frozenset[str] = frozenset(
    {
        "request.args",
        "request.form",
        "request.values",
        "request.data",
        "request.json",
        "request.files",
        "request.headers",
        "request.cookies",
        "request.query_params",
        "request.path_params",
        "request.GET",
        "request.POST",
        "request.body",
        "request.META",
        "sys.argv",
        "os.environ",
    }
)

_PARAM_TAINT_NAMES: frozenset[str] = frozenset(
    {
        "user_input",
        "user_id",
        "username",
        "query",
        "search",
        "term",
        "sql_arg",
        "cmd",
        "command",
        "filename",
        "file_path",
        "filepath",
        "path",
        "rel_path",
        "url",
        "target_url",
        "redirect_url",
        "endpoint",
        "payload",
        "data",
        "raw_data",
        "blob",
        "body",
        "html",
        "comment",
        "message",
        "name",
        "param",
        "req",
        "request",
    }
)

_SANITIZER_CALLS: frozenset[str] = frozenset(
    {
        "html.escape",
        "escape",
        "markupsafe.escape",
        "bleach.clean",
        "shlex.quote",
        "os.path.basename",
        "basename",
        "int",
        "float",
        "bool",
        "uuid.UUID",
        "UUID",
        "urllib.parse.quote",
        "quote",
    }
)

_SQL_EXEC_METHODS: frozenset[str] = frozenset({"execute", "executemany", "executescript", "raw"})
_HTTP_CLIENT_CALLS: frozenset[str] = frozenset(
    {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.head",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.request",
        "urllib.request.urlopen",
        "urllib.urlopen",
        "urlopen",
        "client.get",
        "client.post",
        "session.get",
        "session.post",
    }
)
_WEAK_HASH_CALLS: dict[str, tuple[str, str]] = {
    "hashlib.md5": ("PY-CRYPTO-MD5", "MD5 is cryptographically broken and vulnerable to collisions."),
    "md5": ("PY-CRYPTO-MD5", "MD5 is cryptographically broken and vulnerable to collisions."),
    "hashlib.sha1": ("PY-CRYPTO-SHA1", "SHA-1 is deprecated due to practical collision attacks."),
    "sha1": ("PY-CRYPTO-SHA1", "SHA-1 is deprecated due to practical collision attacks."),
}
_WEAK_CIPHER_SUBSTRINGS: tuple[tuple[str, str, str], ...] = (
    ("DES.new", "PY-CRYPTO-DES", "DES uses an insecure 56-bit key."),
    ("DES3.new", "PY-CRYPTO-3DES", "Triple DES (3DES) is deprecated; use AES-GCM."),
    ("ARC4.new", "PY-CRYPTO-RC4", "RC4 is broken and must not be used."),
    ("RC4.new", "PY-CRYPTO-RC4", "RC4 is broken and must not be used."),
    ("Blowfish.new", "PY-CRYPTO-BLOWFISH", "Blowfish has a small 64-bit block size; use AES-GCM."),
)


@dataclass(slots=True)
class _TaintInfo:
    source: str
    line: int
    variable: str | None = None


def _dotted_name(node: ast.AST) -> str:
    """Resolve an AST Call target or Attribute chain into a dotted string."""
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _contains_sql_keyword(text: str) -> bool:
    return bool(_SQL_KEYWORDS_RE.search(text))


def _expr_contains_sql(node: ast.AST) -> bool:
    """Return True if an expression contains a literal SQL keyword."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _contains_sql_keyword(node.value)
    if isinstance(node, ast.JoinedStr):
        joined = " ".join(
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
        return _contains_sql_keyword(joined)
    if isinstance(node, ast.BinOp):
        return _expr_contains_sql(node.left) or _expr_contains_sql(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _expr_contains_sql(node.func.value)
    return False


def _is_dynamic_string(node: ast.AST) -> bool:
    """Return True if the AST node constructs a string dynamically from non-constant values."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left_const = isinstance(node.left, ast.Constant)
        right_const = isinstance(node.right, ast.Constant)
        return not (left_const and right_const)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return bool(node.args or node.keywords)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join":
        if node.args:
            return not isinstance(node.args[0], ast.Constant)
    return False


def _kwarg_value(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_bool_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_safe_yaml_loader(call: ast.Call) -> bool:
    loader = _kwarg_value(call, "Loader")
    if loader is None and len(call.args) >= 2:
        loader = call.args[1]
    if loader is None:
        return False
    name = _dotted_name(loader)
    return name.endswith("SafeLoader") or name.endswith("CSafeLoader") or name.endswith("BaseLoader")


def _has_non_const_interpolation(node: ast.AST, tainted: dict[str, _TaintInfo]) -> _TaintInfo | None:
    """Return taint metadata if an expression references any tainted variable or source."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return tainted[sub.id]
    return None


def _find_taint_in_expr(
    node: ast.AST,
    tainted: dict[str, _TaintInfo],
    aliases: dict[str, str],
) -> _TaintInfo | None:
    """Check whether an AST expression directly produces or references tainted data."""
    if isinstance(node, ast.Name):
        return tainted.get(node.id)

    if isinstance(node, ast.Call):
        raw_name = _dotted_name(node.func)
        resolved = _resolve_alias(raw_name, aliases)
        if resolved in _SANITIZER_CALLS or raw_name in _SANITIZER_CALLS:
            return None
        if resolved in _TAINT_SOURCE_CALLS or raw_name in _TAINT_SOURCE_CALLS:
            return _TaintInfo(source=resolved or raw_name, line=node.lineno)
        # FastAPI / Flask subscript calls like request.args.get(...)
        if any(raw_name.endswith(s) for s in (".args.get", ".form.get", ".values.get", ".headers.get", ".cookies.get", ".GET.get", ".POST.get")):
            return _TaintInfo(source=raw_name, line=node.lineno)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
            base = _dotted_name(node.func.value)
            if base in tainted:
                return tainted[base]
        # String transformations preserve taint from receiver/arguments
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "strip", "lstrip", "rstrip", "lower", "upper", "replace", "format", "join", "encode", "decode",
        }:
            recv = _find_taint_in_expr(node.func.value, tainted, aliases)
            if recv is not None:
                return recv
        for arg in node.args:
            found = _find_taint_in_expr(arg, tainted, aliases)
            if found is not None:
                return found
        for kw in node.keywords:
            found = _find_taint_in_expr(kw.value, tainted, aliases)
            if found is not None:
                return found
        return None

    if isinstance(node, ast.Attribute):
        name = _resolve_alias(_dotted_name(node), aliases)
        if name in _TAINT_SOURCE_ATTRS:
            return _TaintInfo(source=name, line=node.lineno)
        return _find_taint_in_expr(node.value, tainted, aliases)

    if isinstance(node, ast.Subscript):
        return _find_taint_in_expr(node.value, tainted, aliases)

    if isinstance(node, ast.JoinedStr):
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                found = _find_taint_in_expr(val.value, tainted, aliases)
                if found is not None:
                    return found
        return None

    if isinstance(node, ast.BinOp):
        return _find_taint_in_expr(node.left, tainted, aliases) or _find_taint_in_expr(node.right, tainted, aliases)

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            found = _find_taint_in_expr(elt, tainted, aliases)
            if found is not None:
                return found
        return None

    if isinstance(node, ast.Dict):
        for val in node.values:
            if val is not None:
                found = _find_taint_in_expr(val, tainted, aliases)
                if found is not None:
                    return found
        return None

    if isinstance(node, ast.IfExp):
        return _find_taint_in_expr(node.body, tainted, aliases) or _find_taint_in_expr(node.orelse, tainted, aliases)

    return None


def _resolve_alias(name: str, aliases: dict[str, str]) -> str:
    if not name:
        return ""
    if name in aliases:
        return aliases[name]
    head, sep, tail = name.partition(".")
    if head in aliases and sep:
        return f"{aliases[head]}.{tail}"
    return name


def _collect_import_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _expr_has_path_guard(stmts: list[ast.stmt], target_var: str | None) -> bool:
    """Detect simple path containment guards inside a function body."""
    if not target_var:
        return False
    source_parts = []
    for s in stmts:
        if isinstance(s, ast.If):
            test_src = ast.unparse(s.test) if hasattr(ast, "unparse") else ""
            source_parts.append(test_src)
    joined = " ".join(source_parts)
    if target_var not in joined and "resolved" not in joined and "real_path" not in joined:
        return False
    return any(tok in joined for tok in ("startswith", "is_relative_to", "commonpath", ".."))


def _function_has_ssrf_guard(stmts: list[ast.stmt]) -> bool:
    """Detect simple URL allowlist / host validation checks inside a function."""
    for node in ast.walk(ast.Module(body=stmts, type_ignores=[])):
        if isinstance(node, ast.Call):
            name = _dotted_name(node.func)
            if name.endswith(("urlparse", "urlsplit")):
                # Check if hostname / allowlist / is_private is also referenced
                full = ast.dump(ast.Module(body=stmts, type_ignores=[]))
                if any(k in full for k in ("ALLOW", "allow", "hostname", "netloc", "is_private", "is_loopback")):
                    return True
    return False


class _PythonSecurityVisitor:
    def __init__(self, source: SourceFile, aliases: dict[str, str]) -> None:
        self.source = source
        self.aliases = aliases
        self.findings: list[RawFinding] = []
        self._seen: set[tuple[str, int, str]] = set()

    def _emit(
        self,
        *,
        vuln_type: str,
        node: ast.AST,
        rule_id: str,
        message: str,
        confidence: float,
        taint: _TaintInfo | None = None,
        sink: str = "",
        sink_tag: str | None = None,
        severity_hint: str | None = None,
    ) -> None:
        line_start = getattr(node, "lineno", 1)
        line_end = getattr(node, "end_lineno", None) or line_start
        key = (vuln_type, line_start, rule_id)
        if key in self._seen:
            return
        self._seen.add(key)

        evidence: list[dict[str, Any]] = [
            {"kind": "ast", "rule_id": rule_id, "sink": sink, "line": line_start}
        ]
        if taint is not None:
            evidence.append(
                {
                    "kind": "taint_flow",
                    "source": taint.source,
                    "source_line": taint.line,
                    "variable": taint.variable,
                    "sink": sink,
                    "sink_line": line_start,
                }
            )
        attrs: dict[str, Any] = {"has_taint_flow": taint is not None}
        if sink_tag:
            attrs["sink_tag"] = sink_tag

        self.findings.append(
            RawFinding(
                file_path=self.source.path,
                vuln_type=vuln_type,
                line_start=line_start,
                line_end=line_end,
                source="python_ast",
                detection_source=DetectionSource.AST.value,
                rule_id=rule_id,
                message=message,
                confidence=confidence,
                evidence=evidence,
                severity_hint=severity_hint,
                attrs=attrs,
            )
        )

    def analyze_module(self, tree: ast.Module) -> list[RawFinding]:
        # Module-level statements excluding function/class defs (analyzed with their own scopes)
        top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        self._analyze_block(top_stmts, initial_taint={}, enclosing_stmts=top_stmts)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(node)
            elif isinstance(node, ast.ClassDef):
                class_stmts = [
                    s for s in node.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
                self._analyze_block(class_stmts, initial_taint={}, enclosing_stmts=class_stmts)
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._analyze_function(member)
        return self.findings

    def _analyze_function(self, func: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        tainted: dict[str, _TaintInfo] = {}
        # Mark likely request-derived parameters conservatively
        is_route = bool(func.decorator_list)
        all_args = list(func.args.posonlyargs) + list(func.args.args) + list(func.args.kwonlyargs)
        for arg in all_args:
            if arg.arg in {"self", "cls"}:
                continue
            ann = ast.unparse(arg.annotation) if (arg.annotation and hasattr(ast, "unparse")) else ""
            if is_route or arg.arg.lower() in _PARAM_TAINT_NAMES or ann in {"str", "bytes", "Request"}:
                if is_route or arg.arg.lower() in _PARAM_TAINT_NAMES:
                    tainted[arg.arg] = _TaintInfo(
                        source=f"param:{func.name}.{arg.arg}",
                        line=arg.lineno,
                        variable=arg.arg,
                    )
        self._analyze_block(func.body, initial_taint=tainted, enclosing_stmts=func.body)

    def _analyze_block(
        self,
        stmts: list[ast.stmt],
        *,
        initial_taint: dict[str, _TaintInfo],
        enclosing_stmts: list[ast.stmt],
    ) -> None:
        tainted = dict(initial_taint)
        sql_vars: dict[str, _TaintInfo] = {}
        has_ssrf_guard = _function_has_ssrf_guard(enclosing_stmts)

        for stmt in stmts:
            # Handle nested functions defined inside a function
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(stmt)
                continue

            # Track simple assignments for taint propagation and SQL string construction
            if isinstance(stmt, ast.Assign):
                self._check_expr_calls(stmt.value, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)
                taint = _find_taint_in_expr(stmt.value, tainted, self.aliases)
                is_dyn_sql = _expr_contains_sql(stmt.value) and _is_dynamic_string(stmt.value)
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if taint is not None:
                            tainted[target.id] = _TaintInfo(
                                source=taint.source, line=taint.line, variable=target.id
                            )
                        elif isinstance(stmt.value, ast.Constant) or (
                            isinstance(stmt.value, ast.Call)
                            and _resolve_alias(_dotted_name(stmt.value.func), self.aliases) in _SANITIZER_CALLS
                        ):
                            tainted.pop(target.id, None)
                        if is_dyn_sql and taint is not None:
                            sql_vars[target.id] = taint
                        elif is_dyn_sql:
                            sql_vars[target.id] = _TaintInfo(
                                source="dynamic_sql_string", line=stmt.lineno, variable=target.id
                            )
                        else:
                            sql_vars.pop(target.id, None)
                continue

            if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                self._check_expr_calls(stmt.value, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)
                if isinstance(stmt.target, ast.Name):
                    taint = _find_taint_in_expr(stmt.value, tainted, self.aliases)
                    if taint is not None:
                        tainted[stmt.target.id] = _TaintInfo(
                            source=taint.source, line=taint.line, variable=stmt.target.id
                        )
                    if _expr_contains_sql(stmt.value) and _is_dynamic_string(stmt.value):
                        sql_vars[stmt.target.id] = taint or _TaintInfo(
                            source="dynamic_sql_string", line=stmt.lineno, variable=stmt.target.id
                        )
                continue

            if isinstance(stmt, ast.AugAssign):
                self._check_expr_calls(stmt.value, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)
                if isinstance(stmt.target, ast.Name):
                    taint = _find_taint_in_expr(stmt.value, tainted, self.aliases)
                    if taint is not None:
                        tainted[stmt.target.id] = _TaintInfo(
                            source=taint.source, line=taint.line, variable=stmt.target.id
                        )
                    if isinstance(stmt.op, ast.Add) and (
                        _expr_contains_sql(stmt.value) or stmt.target.id in sql_vars
                    ):
                        sql_vars[stmt.target.id] = taint or sql_vars.get(
                            stmt.target.id,
                            _TaintInfo(source="dynamic_sql_string", line=stmt.lineno, variable=stmt.target.id),
                        )
                continue

            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    self._check_expr_calls(item.context_expr, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)
                self._analyze_block(stmt.body, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                continue

            if isinstance(stmt, ast.If):
                self._check_expr_calls(stmt.test, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)
                self._analyze_block(stmt.body, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                if stmt.orelse:
                    self._analyze_block(stmt.orelse, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                continue

            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                self._check_expr_calls(
                    stmt.iter if isinstance(stmt, (ast.For, ast.AsyncFor)) else stmt.test,
                    tainted,
                    sql_vars,
                    enclosing_stmts,
                    has_ssrf_guard,
                )
                self._analyze_block(stmt.body, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                if stmt.orelse:
                    self._analyze_block(stmt.orelse, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                continue

            if isinstance(stmt, ast.Try):
                self._analyze_block(stmt.body, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                for handler in stmt.handlers:
                    self._analyze_block(handler.body, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                if stmt.orelse:
                    self._analyze_block(stmt.orelse, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                if stmt.finalbody:
                    self._analyze_block(stmt.finalbody, initial_taint=tainted, enclosing_stmts=enclosing_stmts)
                continue

            # Check return / expr / raise / etc.
            self._check_expr_calls(stmt, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)

    def _check_expr_calls(
        self,
        node: ast.AST,
        tainted: dict[str, _TaintInfo],
        sql_vars: dict[str, _TaintInfo],
        enclosing_stmts: list[ast.stmt],
        has_ssrf_guard: bool,
    ) -> None:
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            raw_name = _dotted_name(sub.func)
            resolved = _resolve_alias(raw_name, self.aliases)
            self._inspect_call(sub, raw_name, resolved, tainted, sql_vars, enclosing_stmts, has_ssrf_guard)

    def _inspect_call(
        self,
        call: ast.Call,
        raw_name: str,
        resolved: str,
        tainted: dict[str, _TaintInfo],
        sql_vars: dict[str, _TaintInfo],
        enclosing_stmts: list[ast.stmt],
        has_ssrf_guard: bool,
    ) -> None:
        # 1. SQL Injection (CWE-89)
        if isinstance(call.func, ast.Attribute) and call.func.attr in _SQL_EXEC_METHODS and call.args:
            sql_arg = call.args[0]
            if isinstance(sql_arg, ast.Name) and sql_arg.id in sql_vars:
                taint = sql_vars[sql_arg.id]
                self._emit(
                    vuln_type="sql_injection",
                    node=call,
                    rule_id="PY-SQLI-TAINT-VAR",
                    message=f"Dynamically constructed SQL variable '{sql_arg.id}' passed to {raw_name}()",
                    confidence=0.92 if taint.source != "dynamic_sql_string" else 0.78,
                    taint=taint,
                    sink=raw_name,
                    severity_hint="Critical" if taint.source != "dynamic_sql_string" else "High",
                )
            elif _expr_contains_sql(sql_arg) and _is_dynamic_string(sql_arg):
                taint = _find_taint_in_expr(sql_arg, tainted, self.aliases)
                self._emit(
                    vuln_type="sql_injection",
                    node=call,
                    rule_id="PY-SQLI-INTERPOLATION",
                    message=f"SQL query built with string interpolation/concatenation passed to {raw_name}()",
                    confidence=0.94 if taint else 0.80,
                    taint=taint,
                    sink=raw_name,
                    severity_hint="Critical" if taint else "High",
                )

        # 2. XSS (CWE-79)
        if resolved in {"flask.render_template_string", "render_template_string", "markupsafe.Markup", "Markup", "django.utils.safestring.mark_safe", "mark_safe"}:
            if call.args:
                arg0 = call.args[0]
                taint = _find_taint_in_expr(arg0, tainted, self.aliases)
                if taint is not None or _is_dynamic_string(arg0):
                    self._emit(
                        vuln_type="xss",
                        node=call,
                        rule_id="PY-XSS-UNESCAPED-HTML",
                        message=f"Dynamic or untrusted content passed to unsafe HTML sink {resolved}()",
                        confidence=0.90 if taint else 0.74,
                        taint=taint,
                        sink=resolved,
                        sink_tag="dom_exec",
                        severity_hint="High",
                    )

        # 3. Command Injection (CWE-78)
        if resolved in {"os.system", "os.popen", "system", "popen"}:
            if call.args:
                taint = _find_taint_in_expr(call.args[0], tainted, self.aliases)
                if taint is not None or _is_dynamic_string(call.args[0]):
                    self._emit(
                        vuln_type="command_injection",
                        node=call,
                        rule_id="PY-CMDI-OS-SYSTEM",
                        message=f"Dynamic or untrusted command passed to {resolved}()",
                        confidence=0.95 if taint else 0.82,
                        taint=taint,
                        sink=resolved,
                        severity_hint="Critical",
                    )
        elif resolved in {
            "subprocess.run", "subprocess.Popen", "subprocess.call",
            "subprocess.check_output", "subprocess.check_call",
        }:
            shell_true = _is_bool_true(_kwarg_value(call, "shell"))
            if call.args:
                taint = _find_taint_in_expr(call.args[0], tainted, self.aliases)
                dyn = _is_dynamic_string(call.args[0])
                if shell_true and (taint is not None or dyn):
                    self._emit(
                        vuln_type="command_injection",
                        node=call,
                        rule_id="PY-CMDI-SUBPROCESS-SHELL",
                        message=f"{resolved}() invoked with shell=True and dynamic/untrusted command",
                        confidence=0.95 if taint else 0.82,
                        taint=taint,
                        sink=f"{resolved}(shell=True)",
                        severity_hint="Critical",
                    )
                elif shell_true and isinstance(call.args[0], ast.Name):
                    # Even without explicit taint, passing a variable to shell=True warrants review
                    self._emit(
                        vuln_type="command_injection",
                        node=call,
                        rule_id="PY-CMDI-SHELL-TRUE",
                        message=f"{resolved}() invoked with shell=True and variable argument",
                        confidence=0.72,
                        taint=taint,
                        sink=f"{resolved}(shell=True)",
                        severity_hint="High",
                    )
                elif isinstance(call.args[0], ast.Constant) and shell_true:
                    # Static literal command with shell=True is lower risk
                    pass

        # 4. Path Traversal (CWE-22)
        if resolved in {"open", "io.open", "os.remove", "os.unlink", "shutil.rmtree", "flask.send_file", "send_file", "pathlib.Path"} or raw_name.endswith((".read_text", ".write_text", ".read_bytes", ".write_bytes")):
            target_arg = call.args[0] if call.args else (call.func.value if isinstance(call.func, ast.Attribute) else None)
            if target_arg is not None:
                taint = _find_taint_in_expr(target_arg, tainted, self.aliases)
                if taint is not None:
                    var_name = target_arg.id if isinstance(target_arg, ast.Name) else taint.variable
                    if not _expr_has_path_guard(enclosing_stmts, var_name):
                        is_write = False
                        if resolved in {"open", "io.open"} and len(call.args) >= 2:
                            mode = _const_str(call.args[1]) or ""
                            is_write = any(m in mode for m in ("w", "a", "x", "+"))
                        mode_kw = _kwarg_value(call, "mode")
                        if mode_kw is not None:
                            mode_val = _const_str(mode_kw) or ""
                            is_write = is_write or any(m in mode_val for m in ("w", "a", "x", "+"))
                        if resolved in {"os.remove", "os.unlink", "shutil.rmtree"} or raw_name.endswith((".write_text", ".write_bytes")):
                            is_write = True
                        self._emit(
                            vuln_type="path_traversal",
                            node=call,
                            rule_id="PY-PATH-TRAVERSAL",
                            message=f"Untrusted path reaches {resolved or raw_name}() without containment validation",
                            confidence=0.84,
                            taint=taint,
                            sink=resolved or raw_name,
                            sink_tag="file_write" if is_write else "file_read",
                            severity_hint="Critical" if is_write else "High",
                        )

        # 5. Weak Cryptography (CWE-327)
        if resolved in _WEAK_HASH_CALLS or raw_name in _WEAK_HASH_CALLS:
            rule_id, desc = _WEAK_HASH_CALLS.get(resolved) or _WEAK_HASH_CALLS[raw_name]
            self._emit(
                vuln_type="weak_crypto",
                node=call,
                rule_id=rule_id,
                message=desc,
                confidence=0.88,
                sink=resolved or raw_name,
                severity_hint="Medium",
            )
        if resolved == "hashlib.new" and call.args:
            alg = (_const_str(call.args[0]) or "").lower()
            if alg in {"md5", "sha1", "sha-1", "md4"}:
                self._emit(
                    vuln_type="weak_crypto",
                    node=call,
                    rule_id="PY-CRYPTO-WEAK-HASH-NEW",
                    message=f"hashlib.new('{alg}') uses a deprecated or broken hash algorithm",
                    confidence=0.90,
                    sink=f"hashlib.new({alg})",
                    severity_hint="Medium",
                )
        for suffix, rule_id, desc in _WEAK_CIPHER_SUBSTRINGS:
            if resolved.endswith(suffix) or raw_name.endswith(suffix):
                self._emit(
                    vuln_type="weak_crypto",
                    node=call,
                    rule_id=rule_id,
                    message=desc,
                    confidence=0.92,
                    sink=resolved or raw_name,
                    severity_hint="High",
                )
        if resolved.endswith("AES.new") or raw_name.endswith("AES.new"):
            for arg in list(call.args) + [kw.value for kw in call.keywords]:
                if "MODE_ECB" in _dotted_name(arg):
                    self._emit(
                        vuln_type="weak_crypto",
                        node=call,
                        rule_id="PY-CRYPTO-AES-ECB",
                        message="AES in ECB mode leaks plaintext block patterns; use AES-GCM instead",
                        confidence=0.95,
                        sink="AES.MODE_ECB",
                        sink_tag="ecb_mode",
                        severity_hint="High",
                    )

        # 6. Insecure Deserialization (CWE-502)
        if resolved in {"pickle.loads", "pickle.load", "_pickle.loads", "_pickle.load", "cPickle.loads", "cPickle.load"}:
            taint = _find_taint_in_expr(call.args[0], tainted, self.aliases) if call.args else None
            self._emit(
                vuln_type="insecure_deserialization",
                node=call,
                rule_id="PY-DESER-PICKLE",
                message=f"{resolved}() can execute arbitrary code when deserializing untrusted data",
                confidence=0.96 if taint else 0.88,
                taint=taint,
                sink=resolved,
                severity_hint="Critical",
            )
        elif resolved in {"marshal.loads", "marshal.load"}:
            taint = _find_taint_in_expr(call.args[0], tainted, self.aliases) if call.args else None
            self._emit(
                vuln_type="insecure_deserialization",
                node=call,
                rule_id="PY-DESER-MARSHAL",
                message=f"{resolved}() is unsafe on untrusted data",
                confidence=0.90 if taint else 0.82,
                taint=taint,
                sink=resolved,
                severity_hint="High",
            )
        elif resolved in {"yaml.load", "yaml.unsafe_load"}:
            if resolved == "yaml.unsafe_load" or not _is_safe_yaml_loader(call):
                taint = _find_taint_in_expr(call.args[0], tainted, self.aliases) if call.args else None
                self._emit(
                    vuln_type="insecure_deserialization",
                    node=call,
                    rule_id="PY-DESER-YAML",
                    message=f"{resolved}() without SafeLoader can instantiate arbitrary Python objects",
                    confidence=0.94 if taint else 0.86,
                    taint=taint,
                    sink=resolved,
                    severity_hint="Critical",
                )
        elif resolved == "jsonpickle.decode":
            taint = _find_taint_in_expr(call.args[0], tainted, self.aliases) if call.args else None
            self._emit(
                vuln_type="insecure_deserialization",
                node=call,
                rule_id="PY-DESER-JSONPICKLE",
                message="jsonpickle.decode() allows arbitrary object instantiation",
                confidence=0.92,
                taint=taint,
                sink=resolved,
                severity_hint="Critical",
            )

        # 7. SSRF (CWE-918)
        if resolved in _HTTP_CLIENT_CALLS or raw_name in _HTTP_CLIENT_CALLS:
            url_arg = None
            if resolved.endswith(".request") and len(call.args) >= 2:
                url_arg = call.args[1]
            elif call.args:
                url_arg = call.args[0]
            else:
                url_arg = _kwarg_value(call, "url")
            if url_arg is not None and not isinstance(url_arg, ast.Constant):
                taint = _find_taint_in_expr(url_arg, tainted, self.aliases)
                if taint is not None and not has_ssrf_guard:
                    self._emit(
                        vuln_type="ssrf",
                        node=call,
                        rule_id="PY-SSRF-HTTP-CLIENT",
                        message=f"Untrusted URL passed to outbound HTTP request {resolved or raw_name}()",
                        confidence=0.88,
                        taint=taint,
                        sink=resolved or raw_name,
                        severity_hint="High",
                    )


def analyze_python(source: SourceFile) -> list[RawFinding]:
    """Run AST-based vulnerability analysis on a Python source file."""
    if not source.text or not source.text.strip():
        return []
    try:
        tree = ast.parse(source.text, filename=source.path)
    except SyntaxError:
        return []
    aliases = _collect_import_aliases(tree)
    visitor = _PythonSecurityVisitor(source, aliases)
    return visitor.analyze_module(tree)
