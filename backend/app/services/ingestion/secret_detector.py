"""Pattern-based, context-aware, and entropy-based secret detection with FP reduction."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.services.ingestion.types import SecretMatch
from app.utils.entropy import is_high_entropy, shannon_entropy

_ALREADY_REDACTED_RE = re.compile(r"\[REDACTED_[A-Z0-9_]+\]")

_PLACEHOLDER_RE = re.compile(
    r"(?:^|[_\-\s./])(?:"
    r"changeme|change_me|your_api_key|your-api-key|your_secret|your-secret|"
    r"your_token|your-token|your_password|placeholder|example|sample|dummy|"
    r"test_key|test_secret|fake_key|replace_me|insert_here"
    r")(?:$|[_\-\s./])",
    re.IGNORECASE,
)

_ENV_LOOKUP_RE = re.compile(
    r"^(?:os\.environ|os\.getenv|process\.env|System\.getenv|getenv|env\(|config\[|settings\.)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class _Rule:
    rule_id: str
    secret_type: str
    placeholder: str
    severity: str
    confidence: float
    pattern: re.Pattern[str]
    group: int = 0


_DIRECT_RULES: tuple[_Rule, ...] = (
    _Rule(
        rule_id="SEC-PEM-KEY",
        secret_type="private_key",
        placeholder="[REDACTED_PRIVATE_KEY]",
        severity="Critical",
        confidence=0.99,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    _Rule(
        rule_id="SEC-AWS-KEY-ID",
        secret_type="cloud_credential",
        placeholder="[REDACTED_AWS_KEY]",
        severity="High",
        confidence=0.96,
        pattern=re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
    ),
    _Rule(
        rule_id="SEC-GITHUB-TOKEN",
        secret_type="access_token",
        placeholder="[REDACTED_GITHUB_TOKEN]",
        severity="Critical",
        confidence=0.98,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
    ),
    _Rule(
        rule_id="SEC-GROQ-KEY",
        secret_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        severity="High",
        confidence=0.97,
        pattern=re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    ),
    _Rule(
        rule_id="SEC-SLACK-TOKEN",
        secret_type="access_token",
        placeholder="[REDACTED_SLACK_TOKEN]",
        severity="High",
        confidence=0.96,
        pattern=re.compile(r"\bxox[baprs]-[0-9]{8,}-[0-9A-Za-z-]{10,}\b"),
    ),
    _Rule(
        rule_id="SEC-GOOGLE-API-KEY",
        secret_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        severity="High",
        confidence=0.95,
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    _Rule(
        rule_id="SEC-STRIPE-KEY",
        secret_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        severity="Critical",
        confidence=0.97,
        pattern=re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    ),
    _Rule(
        rule_id="SEC-SENDGRID-KEY",
        secret_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        severity="High",
        confidence=0.96,
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    ),
    _Rule(
        rule_id="SEC-OPENAI-KEY",
        secret_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        severity="High",
        confidence=0.93,
        pattern=re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    _Rule(
        rule_id="SEC-JWT-TOKEN",
        secret_type="jwt_token",
        placeholder="[REDACTED_JWT]",
        severity="High",
        confidence=0.92,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    _Rule(
        rule_id="SEC-DB-URI",
        secret_type="database_credential",
        placeholder="[REDACTED_DB_CREDENTIAL]",
        severity="Critical",
        confidence=0.95,
        pattern=re.compile(
            r"(?:postgres(?:ql)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?|redis|mssql|oracle|amqp|sqlite)://"
            r"([^:\s'\"`]+:[^@\s'\"`]+)@[^\s'\"`]+",
            re.IGNORECASE,
        ),
        group=1,
    ),
    _Rule(
        rule_id="SEC-BEARER-TOKEN",
        secret_type="access_token",
        placeholder="[REDACTED_BEARER_TOKEN]",
        severity="High",
        confidence=0.88,
        pattern=re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{16,}=*)"),
        group=1,
    ),
)

_CONTEXT_ASSIGN_RE = re.compile(
    r"""(?i)\b(?P<key>[A-Za-z0-9_.-]*(?:"""
    r"""api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|"""
    r"""auth[_-]?token|bearer[_-]?token|jwt[_-]?secret|private[_-]?key|encryption[_-]?key|"""
    r"""signing[_-]?key|aws[_-]?secret[_-]?access[_-]?key|db[_-]?pass(?:word)?|"""
    r"""database[_-]?password|passwd|password|pwd|secret|token|credential"""
    r"""))\b\s*(?:=|:)\s*(?:(?P<quote>["'`])(?P<qval>[^"'`\r\n]{4,256})(?P=quote)|(?P<uval>[^\s"'`#;,)}\]]{6,256}))"""
)

_QUOTED_STRING_RE = re.compile(
    r"""(?P<quote>["'`])(?P<val>[^"'`\r\n\\]{16,256})(?P=quote)"""
)


def _line_col_from_offset(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset - last_nl if last_nl != -1 else offset + 1
    return line, col


def _classify_key_name(key_name: str) -> tuple[str, str]:
    k = key_name.lower()
    if "jwt" in k:
        return "jwt_secret", "[REDACTED_JWT_SECRET]"
    if "pass" in k or "pwd" in k:
        return "password", "[REDACTED_PASSWORD]"
    if "aws" in k or "cloud" in k:
        return "cloud_credential", "[REDACTED_CLOUD_CREDENTIAL]"
    if "db_" in k or "database" in k:
        return "database_credential", "[REDACTED_DB_CREDENTIAL]"
    if "private" in k:
        return "private_key", "[REDACTED_PRIVATE_KEY]"
    if "token" in k:
        return "access_token", "[REDACTED_TOKEN]"
    if "api" in k:
        return "api_key", "[REDACTED_API_KEY]"
    return "hardcoded_secret", "[REDACTED_SECRET]"


def _is_false_positive_value(
    value: str,
    *,
    key_name: str = "",
    check_placeholders: bool = True,
) -> bool:
    stripped = value.strip()
    if not stripped or len(stripped) < 4:
        return True
    if _ALREADY_REDACTED_RE.search(stripped):
        return True
    lower = stripped.lower()
    if check_placeholders and (
        _PLACEHOLDER_RE.search(lower)
        or lower.startswith("<your")
        or "xxx" in lower
        or "****" in lower
    ):
        return True
    if lower in {"true", "false", "null", "none", "undefined", "localhost", "127.0.0.1", "0.0.0.0"}:
        return True
    if _ENV_LOOKUP_RE.match(stripped):
        return True
    # Template/interpolation variables like ${SECRET} or {{SECRET}} or %(secret)s
    if (stripped.startswith("${") and stripped.endswith("}")) or (
        stripped.startswith("{{") and stripped.endswith("}}")
    ):
        return True
    # URLs without embedded credentials
    if (lower.startswith("http://") or lower.startswith("https://")) and "@" not in stripped:
        return True
    # Standard filesystem paths or module imports
    if stripped.startswith(("/", "./", "../", "C:\\")) and "secret" not in key_name.lower():
        return True
    # Purely repeated single character e.g. "00000000" or "aaaaaaaa"
    if len(set(stripped)) <= 2:
        return True
    return False


def _is_non_secret_high_entropy_literal(value: str) -> bool:
    lower = value.lower()
    if lower.startswith(("http://", "https://", "data:image/", "/", "./", "../")):
        return True
    # Standard UUID v4 format is commonly an identifier, not necessarily a secret
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", lower):
        return True
    # Long hex digests without secret context are often SHA-256 checksums / test vectors
    if re.fullmatch(r"[0-9a-f]{64}", lower):
        return True
    return False


def detect_secrets(text: str, *, include_entropy: bool = True) -> list[SecretMatch]:
    """Detect credentials, keys, tokens, and suspicious high-entropy strings in ``text``.

    Never includes the raw secret text in returned objects or logs.
    """
    if not text:
        return []

    matches: list[SecretMatch] = []
    covered_spans: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in covered_spans)

    # 1. Direct high-precision regex rules (do not skip PEM/provider formats on placeholder substrings)
    for rule in _DIRECT_RULES:
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            value = m.group(rule.group)
            if _is_false_positive_value(value, check_placeholders=(rule.rule_id == "SEC-BEARER-TOKEN")):
                continue
            if _overlaps(start, end):
                continue
            line, col_start = _line_col_from_offset(text, start)
            _, col_end = _line_col_from_offset(text, end)
            matches.append(
                SecretMatch(
                    rule_id=rule.rule_id,
                    secret_type=rule.secret_type,
                    line=line,
                    col_start=col_start,
                    col_end=col_end,
                    start_offset=start,
                    end_offset=end,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    placeholder=rule.placeholder,
                    entropy=shannon_entropy(value),
                    context="pattern",
                )
            )
            covered_spans.append((start, end))

    # 2. Context-aware key/value assignments (e.g. password="...", API_KEY=...)
    for m in _CONTEXT_ASSIGN_RE.finditer(text):
        key_name = m.group("key")
        val_group = "qval" if m.group("qval") is not None else "uval"
        value = m.group(val_group)
        if value is None:
            continue
        start, end = m.span(val_group)
        if _overlaps(start, end):
            continue
        if _is_false_positive_value(value, key_name=key_name):
            continue
        # For unquoted assignments in Python/JS, ignore obvious function/identifier refs unless .env-like
        if val_group == "uval" and ("(" in value or value.isidentifier() and len(value) < 12):
            continue

        secret_type, placeholder = _classify_key_name(key_name)
        ent = shannon_entropy(value)
        confidence = 0.85 if ent >= 3.0 else 0.72
        line, col_start = _line_col_from_offset(text, start)
        _, col_end = _line_col_from_offset(text, end)
        matches.append(
            SecretMatch(
                rule_id="SEC-CONTEXT-ASSIGN",
                secret_type=secret_type,
                line=line,
                col_start=col_start,
                col_end=col_end,
                start_offset=start,
                end_offset=end,
                severity="High",
                confidence=confidence,
                placeholder=placeholder,
                entropy=ent,
                context="assignment",
            )
        )
        covered_spans.append((start, end))

    # 3. Entropy-based detection for unlabelled high-entropy string literals
    if include_entropy:
        for m in _QUOTED_STRING_RE.finditer(text):
            value = m.group("val")
            start, end = m.span("val")
            if _overlaps(start, end):
                continue
            if _is_false_positive_value(value) or _is_non_secret_high_entropy_literal(value):
                continue
            if is_high_entropy(value, min_length=20, threshold=4.1, min_classes=3):
                line, col_start = _line_col_from_offset(text, start)
                _, col_end = _line_col_from_offset(text, end)
                matches.append(
                    SecretMatch(
                        rule_id="SEC-HIGH-ENTROPY",
                        secret_type="high_entropy_secret",
                        line=line,
                        col_start=col_start,
                        col_end=col_end,
                        start_offset=start,
                        end_offset=end,
                        severity="Medium",
                        confidence=0.68,
                        placeholder="[REDACTED_HIGH_ENTROPY]",
                        entropy=shannon_entropy(value),
                        context="entropy",
                    )
                )
                covered_spans.append((start, end))

    matches.sort(key=lambda item: (item.start_offset, item.end_offset))
    return matches
