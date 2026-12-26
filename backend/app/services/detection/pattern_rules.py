"""Pattern-based static analysis with lightweight taint tracking for Java and JavaScript.

Comments are stripped via ``lexer.strip_c_style_comments`` while preserving exact line
numbers so rules never fire on commented-out code. Never executes source code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.core.enums import DetectionSource
from app.services.detection.lexer import line_number_at, strip_c_style_comments
from app.services.detection.types import RawFinding, SourceFile


@dataclass(frozen=True, slots=True)
class _PatternRule:
    rule_id: str
    vuln_type: str
    languages: frozenset[str]
    pattern: re.Pattern[str]
    message: str
    confidence: float
    severity_hint: str
    sink_tag: str | None = None
    requires_no_guard: re.Pattern[str] | None = None


_JAVA_TAINT_RE = re.compile(
    r"""(?:\b(?:String|Object|var)\s+)?([A-Za-z_]\w*)\s*=\s*
    (?:request\.getParameter|req\.getParameter|request\.getHeader|request\.getQueryString|
       args\[|scanner\.nextLine|reader\.readLine|@RequestParam|@PathVariable)""",
    re.VERBOSE,
)

_JS_TAINT_RE = re.compile(
    r"""(?:const|let|var)?\s*([A-Za-z_$]\w*)\s*=\s*
    (?:req\.query|req\.params|req\.body|req\.headers|req\.cookies|
       window\.location|document\.location|location\.search|location\.hash|
       new\s+URLSearchParams)""",
    re.VERBOSE,
)

_RULES: tuple[_PatternRule, ...] = (
    # ---------------- SQL Injection (CWE-89) ----------------
    _PatternRule(
        rule_id="JAVA-SQLI-CONCAT",
        vuln_type="sql_injection",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\b(?:executeQuery|executeUpdate|execute)\s*\(\s*(?:"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+|\w+\s*\+\s*["'])""",
            re.IGNORECASE,
        ),
        message="SQL query constructed by string concatenation passed to JDBC Statement",
        confidence=0.90,
        severity_hint="High",
    ),
    _PatternRule(
        rule_id="JAVA-SQLI-VAR-CONCAT",
        vuln_type="sql_injection",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\b(?:String\s+\w+\s*=\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^"]*"\s*\+\s*[A-Za-z_]\w*)""",
            re.IGNORECASE,
        ),
        message="SQL query string built via concatenation with variable",
        confidence=0.84,
        severity_hint="High",
    ),
    _PatternRule(
        rule_id="JS-SQLI-TEMPLATE",
        vuln_type="sql_injection",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\b(?:query|execute|raw)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{""",
            re.IGNORECASE,
        ),
        message="SQL query built using template literal interpolation",
        confidence=0.92,
        severity_hint="High",
    ),
    _PatternRule(
        rule_id="JS-SQLI-CONCAT",
        vuln_type="sql_injection",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\b(?:query|execute|raw)\s*\(\s*["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+""",
            re.IGNORECASE,
        ),
        message="SQL query built using string concatenation",
        confidence=0.88,
        severity_hint="High",
    ),
    # ---------------- XSS (CWE-79) ----------------
    _PatternRule(
        rule_id="JAVA-XSS-WRITER",
        vuln_type="xss",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\bgetWriter\s*\(\s*\)\s*\.\s*(?:println|print|write)\s*\([^;]*(?:request\.getParameter|\+)""",
            re.IGNORECASE,
        ),
        message="Unescaped request data written directly to HTTP response writer",
        confidence=0.88,
        severity_hint="High",
    ),
    _PatternRule(
        rule_id="JS-XSS-INNERHTML",
        vuln_type="xss",
        languages=frozenset({"javascript"}),
        pattern=re.compile(r"""\.\s*(?:innerHTML|outerHTML)\s*=\s*(?!["'][^"'<]*["']\s*;)"""),
        message="Dynamic assignment to innerHTML/outerHTML may cause DOM XSS",
        confidence=0.84,
        severity_hint="High",
        sink_tag="dom_exec",
    ),
    _PatternRule(
        rule_id="JS-XSS-DOCUMENT-WRITE",
        vuln_type="xss",
        languages=frozenset({"javascript"}),
        pattern=re.compile(r"""\bdocument\.write(?:ln)?\s*\(\s*(?!["'][^"']*["']\s*\))"""),
        message="Dynamic content passed to document.write() may cause XSS",
        confidence=0.86,
        severity_hint="High",
        sink_tag="dom_exec",
    ),
    _PatternRule(
        rule_id="JS-XSS-RES-SEND",
        vuln_type="xss",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\bres\.send\s*\(\s*(?:`[^`]*<[^>]+>[^`]*\$\{|["'][^"']*<[^>]+>[^"']*["']\s*\+)""",
            re.IGNORECASE,
        ),
        message="Unescaped dynamic HTML sent via res.send()",
        confidence=0.86,
        severity_hint="High",
    ),
    _PatternRule(
        rule_id="JS-XSS-DANGEROUS-HTML",
        vuln_type="xss",
        languages=frozenset({"javascript"}),
        pattern=re.compile(r"""\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:"""),
        message="React dangerouslySetInnerHTML used; ensure content is strictly sanitized",
        confidence=0.76,
        severity_hint="Medium",
    ),
    # ---------------- Command Injection (CWE-78) ----------------
    _PatternRule(
        rule_id="JAVA-CMDI-RUNTIME-EXEC",
        vuln_type="command_injection",
        languages=frozenset({"java"}),
        pattern=re.compile(r"""\bRuntime\.getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*(?!["'][^"']*["']\s*\))"""),
        message="Dynamic command passed to Runtime.getRuntime().exec()",
        confidence=0.90,
        severity_hint="Critical",
    ),
    _PatternRule(
        rule_id="JAVA-CMDI-PROCESSBUILDER-SHELL",
        vuln_type="command_injection",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\bnew\s+ProcessBuilder\s*\([^)]*(?:"(?:/bin/)?(?:sh|bash)"|"cmd\.exe")[^)]*\+""",
            re.IGNORECASE,
        ),
        message="Shell command concatenation inside ProcessBuilder",
        confidence=0.90,
        severity_hint="Critical",
    ),
    _PatternRule(
        rule_id="JS-CMDI-EXEC",
        vuln_type="command_injection",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\b(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|[A-Za-z_$]\w*)"""
        ),
        message="Dynamic command passed to child_process.exec/execSync()",
        confidence=0.90,
        severity_hint="Critical",
    ),
    _PatternRule(
        rule_id="JS-CMDI-SPAWN-SHELL",
        vuln_type="command_injection",
        languages=frozenset({"javascript"}),
        pattern=re.compile(r"""\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^;]*\bshell\s*:\s*true"""),
        message="Process spawned with shell: true option",
        confidence=0.84,
        severity_hint="High",
    ),
    # ---------------- Path Traversal (CWE-22) ----------------
    _PatternRule(
        rule_id="JAVA-PATH-TRAVERSAL",
        vuln_type="path_traversal",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\bnew\s+(?:File|FileInputStream|FileOutputStream)\s*\([^;]*(?:request\.getParameter|\+\s*[A-Za-z_]\w*)"""
        ),
        message="File path built dynamically without verified directory containment",
        confidence=0.80,
        severity_hint="High",
        requires_no_guard=re.compile(r"getCanonicalPath\s*\(|normalize\s*\(|startsWith\s*\("),
    ),
    _PatternRule(
        rule_id="JS-PATH-TRAVERSAL",
        vuln_type="path_traversal",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream)\s*\([^;]*(?:req\.|path\.join\s*\([^)]*req\.|\+\s*[A-Za-z_$]\w*|`[^`]*\$\{)"""
        ),
        message="Filesystem operation uses dynamic or request-derived path without boundary check",
        confidence=0.82,
        severity_hint="High",
        requires_no_guard=re.compile(r"path\.resolve|startsWith\s*\("),
    ),
    # ---------------- Weak Cryptography (CWE-327) ----------------
    _PatternRule(
        rule_id="JAVA-CRYPTO-WEAK-DIGEST",
        vuln_type="weak_crypto",
        languages=frozenset({"java"}),
        pattern=re.compile(r"""\bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)""", re.IGNORECASE),
        message="Weak hash algorithm (MD5/SHA-1) requested via MessageDigest.getInstance()",
        confidence=0.92,
        severity_hint="Medium",
    ),
    _PatternRule(
        rule_id="JAVA-CRYPTO-WEAK-CIPHER",
        vuln_type="weak_crypto",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\bCipher\.getInstance\s*\(\s*["'](?:DES|DESede|RC4|Blowfish|AES/ECB)[^"']*["']\s*\)""",
            re.IGNORECASE,
        ),
        message="Weak cipher or ECB mode requested via Cipher.getInstance()",
        confidence=0.94,
        severity_hint="High",
        sink_tag="ecb_mode",
    ),
    _PatternRule(
        rule_id="JS-CRYPTO-WEAK-HASH",
        vuln_type="weak_crypto",
        languages=frozenset({"javascript"}),
        pattern=re.compile(r"""\bcreateHash\s*\(\s*["'](?:md5|sha1|md4)["']\s*\)""", re.IGNORECASE),
        message="Weak hash algorithm (MD5/SHA-1) used in crypto.createHash()",
        confidence=0.92,
        severity_hint="Medium",
    ),
    _PatternRule(
        rule_id="JS-CRYPTO-WEAK-CIPHER",
        vuln_type="weak_crypto",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\bcreateCipher(?:iv)?\s*\(\s*["'](?:des|rc4|bf|aes-\d+-ecb)[^"']*["']""",
            re.IGNORECASE,
        ),
        message="Deprecated cipher or ECB mode used in crypto.createCipher/createCipheriv()",
        confidence=0.93,
        severity_hint="High",
        sink_tag="ecb_mode",
    ),
    # ---------------- Insecure Deserialization (CWE-502) ----------------
    _PatternRule(
        rule_id="JAVA-DESER-OBJECT-INPUT",
        vuln_type="insecure_deserialization",
        languages=frozenset({"java"}),
        pattern=re.compile(r"""\bObjectInputStream\b[\s\S]{0,160}\.\s*readObject\s*\(\s*\)"""),
        message="ObjectInputStream.readObject() deserializes arbitrary Java objects",
        confidence=0.90,
        severity_hint="Critical",
    ),
    _PatternRule(
        rule_id="JAVA-DESER-XMLDECODER",
        vuln_type="insecure_deserialization",
        languages=frozenset({"java"}),
        pattern=re.compile(r"""\bnew\s+XMLDecoder\s*\("""),
        message="XMLDecoder can execute arbitrary Java methods during deserialization",
        confidence=0.92,
        severity_hint="Critical",
    ),
    _PatternRule(
        rule_id="JS-DESER-EVAL",
        vuln_type="insecure_deserialization",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\b(?:node-serialize|serialize-javascript)\b[\s\S]{0,80}\bunserialize\s*\(|\bunserialize\s*\(|\beval\s*\(\s*["']?\s*\(|new\s+Function\s*\("""
        ),
        message="Unsafe deserialization or dynamic code evaluation detected",
        confidence=0.88,
        severity_hint="Critical",
    ),
    _PatternRule(
        rule_id="JS-DESER-YAML-LOAD",
        vuln_type="insecure_deserialization",
        languages=frozenset({"javascript"}),
        pattern=re.compile(r"""\byaml\.load\s*\("""),
        message="js-yaml load() may instantiate unsafe types depending on schema; prefer strict JSON or FAILSAFE_SCHEMA",
        confidence=0.74,
        severity_hint="High",
    ),
    # ---------------- SSRF (CWE-918) ----------------
    _PatternRule(
        rule_id="JAVA-SSRF-URL-CONN",
        vuln_type="ssrf",
        languages=frozenset({"java"}),
        pattern=re.compile(
            r"""\bnew\s+URL\s*\(\s*(?:request\.getParameter\s*\([^)]*\)|[A-Za-z_]\w*)\s*\)[\s\S]{0,120}\.\s*openConnection\s*\("""
        ),
        message="Dynamic URL passed to URL.openConnection() without allowlist validation",
        confidence=0.80,
        severity_hint="High",
        requires_no_guard=re.compile(r"ALLOWED_HOSTS|allowlist|getHost\s*\(\s*\)\s*\.equals"),
    ),
    _PatternRule(
        rule_id="JS-SSRF-FETCH",
        vuln_type="ssrf",
        languages=frozenset({"javascript"}),
        pattern=re.compile(
            r"""\b(?:fetch|axios\.(?:get|post|put|delete)|http\.get|https\.get)\s*\(\s*(?:req\.(?:query|params|body)|`[^`]*\$\{|["'][^"']*["']\s*\+)"""
        ),
        message="Dynamic or request-controlled URL passed to outbound HTTP request",
        confidence=0.84,
        severity_hint="High",
        requires_no_guard=re.compile(r"ALLOWED_HOSTS|allowlist|new\s+URL\s*\("),
    ),
)


def _collect_tainted_vars(code: str, language: str) -> dict[str, int]:
    tainted: dict[str, int] = {}
    regex = _JAVA_TAINT_RE if language == "java" else _JS_TAINT_RE
    for match in regex.finditer(code):
        tainted[match.group(1)] = line_number_at(code, match.start())
    return tainted


def analyze_patterns(source: SourceFile) -> tuple[list[RawFinding], list[str]]:
    """Run pattern-based static analysis for Java and JavaScript files.

    Returns ``(findings, notes)``.
    """
    lang = (source.language or "").lower()
    if lang not in {"java", "javascript"} or not source.text.strip():
        return [], []

    lex = strip_c_style_comments(source.text)
    code = lex.code_no_comments
    notes: list[str] = []
    if not lex.delimiter_balanced and lex.unbalanced_detail:
        notes.append(f"{source.path}: delimiter check warning ({lex.unbalanced_detail}).")

    tainted_vars = _collect_tainted_vars(code, lang)
    findings: list[RawFinding] = []
    seen: set[tuple[str, int, str]] = set()

    for rule in _RULES:
        if lang not in rule.languages:
            continue
        if rule.requires_no_guard and rule.requires_no_guard.search(code):
            continue
        for match in rule.pattern.finditer(code):
            line_start = line_number_at(code, match.start())
            line_end = line_number_at(code, match.end())
            key = (rule.vuln_type, line_start, rule.rule_id)
            if key in seen:
                continue
            seen.add(key)

            snippet = match.group(0)
            taint_var = next((v for v in tainted_vars if re.search(rf"\b{re.escape(v)}\b", snippet)), None)
            confidence = min(0.95, rule.confidence + (0.06 if taint_var else 0.0))

            evidence: list[dict[str, object]] = [
                {"kind": "pattern", "rule_id": rule.rule_id, "language": lang, "line": line_start}
            ]
            if taint_var is not None:
                evidence.append(
                    {
                        "kind": "taint_flow",
                        "source": f"var:{taint_var}",
                        "source_line": tainted_vars[taint_var],
                        "sink_line": line_start,
                    }
                )

            attrs: dict[str, object] = {"has_taint_flow": taint_var is not None}
            if rule.sink_tag:
                attrs["sink_tag"] = rule.sink_tag

            findings.append(
                RawFinding(
                    file_path=source.path,
                    vuln_type=rule.vuln_type,
                    line_start=line_start,
                    line_end=line_end,
                    source="pattern_rules",
                    detection_source=DetectionSource.SAST.value,
                    rule_id=rule.rule_id,
                    message=rule.message,
                    confidence=confidence,
                    evidence=evidence,
                    severity_hint=rule.severity_hint,
                    attrs=attrs,
                )
            )

    # Lightweight JS/Java variable-taint sink check when a tainted variable flows directly to a sink
    if tainted_vars:
        sink_specs = (
            [
                ("sql_injection", "JAVA-TAINT-SQLI", r"\b(?:executeQuery|executeUpdate)\s*\(\s*({vars})\b", "Tainted variable passed to SQL execution sink"),
                ("command_injection", "JAVA-TAINT-CMDI", r"\bRuntime\.getRuntime\(\)\.exec\s*\(\s*({vars})\b", "Tainted variable passed to Runtime.exec()"),
                ("ssrf", "JAVA-TAINT-SSRF", r"\bnew\s+URL\s*\(\s*({vars})\s*\)", "Tainted variable used to construct outbound URL"),
            ]
            if lang == "java"
            else [
                ("sql_injection", "JS-TAINT-SQLI", r"\b(?:query|execute)\s*\(\s*({vars})\b", "Tainted variable passed to SQL query sink"),
                ("command_injection", "JS-TAINT-CMDI", r"\bexec(?:Sync)?\s*\(\s*({vars})\b", "Tainted variable passed to command execution sink"),
                ("ssrf", "JS-TAINT-SSRF", r"\b(?:fetch|axios\.get)\s*\(\s*({vars})\b", "Tainted variable passed to outbound HTTP request"),
            ]
        )
        alt_vars = "|".join(re.escape(v) for v in sorted(tainted_vars))
        for vuln_type, rule_id, tmpl, msg in sink_specs:
            rx = re.compile(tmpl.format(vars=alt_vars))
            for match in rx.finditer(code):
                line_start = line_number_at(code, match.start())
                if any(f.vuln_type == vuln_type and f.line_start == line_start for f in findings):
                    continue
                var = match.group(1)
                findings.append(
                    RawFinding(
                        file_path=source.path,
                        vuln_type=vuln_type,
                        line_start=line_start,
                        line_end=line_start,
                        source="pattern_rules",
                        detection_source=DetectionSource.SAST.value,
                        rule_id=rule_id,
                        message=msg,
                        confidence=0.86,
                        evidence=[
                            {"kind": "taint_flow", "source": f"var:{var}", "source_line": tainted_vars[var], "sink_line": line_start}
                        ],
                        severity_hint="High",
                        attrs={"has_taint_flow": True},
                    )
                )

    return findings, notes
