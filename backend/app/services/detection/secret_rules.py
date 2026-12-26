"""Hardcoded secret detection rules (CWE-798) that NEVER emit or log raw secret values."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from app.core.enums import DetectionSource
from app.services.detection.lexer import line_number_at
from app.services.detection.types import RawFinding, SourceFile

_ALREADY_REDACTED_RE = re.compile(r"\[REDACTED_[A-Z0-9_]+\]")

_PLACEHOLDER_RE = re.compile(
    r"(?:^|[_\-\s./])(?:"
    r"changeme|change_me|your_api_key|your-api-key|your_secret|your-secret|"
    r"your_token|your-token|your_password|placeholder|example|sample|dummy|"
    r"test_key|test_secret|fake_key|replace_me|insert_here|none|null|empty|todo|xxx+"
    r")(?:$|[_\-\s./])",
    re.IGNORECASE,
)

_ENV_LOOKUP_RE = re.compile(
    r"(?:os\.environ|os\.getenv|process\.env|System\.getenv|getenv\(|settings\.|config\.|config\[)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class _SecretRule:
    rule_id: str
    secret_type: str
    label: str
    confidence: float
    severity_hint: str
    pattern: re.Pattern[str]
    value_group: int = 0
    min_entropy: float = 0.0
    check_placeholder: bool = True


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 4:
        return True
    if _ALREADY_REDACTED_RE.search(stripped):
        return True
    if _PLACEHOLDER_RE.search(stripped):
        return True
    if len(set(stripped.lower())) <= 2:
        return True
    return False


_RULES: tuple[_SecretRule, ...] = (
    _SecretRule(
        rule_id="SEC-PEM-PRIVATE-KEY",
        secret_type="private_key",
        label="Embedded PEM private key detected",
        confidence=0.98,
        severity_hint="Critical",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
        check_placeholder=False,
    ),
    _SecretRule(
        rule_id="SEC-AWS-ACCESS-KEY",
        secret_type="cloud_credential",
        label="Hardcoded AWS access key ID detected",
        confidence=0.95,
        severity_hint="Critical",
        pattern=re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
    ),
    _SecretRule(
        rule_id="SEC-GITHUB-TOKEN",
        secret_type="api_token",
        label="Hardcoded GitHub personal access token detected",
        confidence=0.95,
        severity_hint="High",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    _SecretRule(
        rule_id="SEC-GROQ-KEY",
        secret_type="api_token",
        label="Hardcoded Groq API key detected",
        confidence=0.95,
        severity_hint="High",
        pattern=re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    ),
    _SecretRule(
        rule_id="SEC-OPENAI-KEY",
        secret_type="api_token",
        label="Hardcoded API key matching sk- prefix detected",
        confidence=0.90,
        severity_hint="High",
        pattern=re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
    ),
    _SecretRule(
        rule_id="SEC-SLACK-TOKEN",
        secret_type="api_token",
        label="Hardcoded Slack token detected",
        confidence=0.94,
        severity_hint="High",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    _SecretRule(
        rule_id="SEC-DB-URL-CRED",
        secret_type="database_credential",
        label="Database connection URI with embedded credentials detected",
        confidence=0.90,
        severity_hint="Critical",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql)://[^:/\s'\"`]+:([^@/\s'\"`]+)@[^/\s'\"`]+",
            re.IGNORECASE,
        ),
        value_group=1,
    ),
    _SecretRule(
        rule_id="SEC-ASSIGN-CREDENTIAL",
        secret_type="hardcoded_password",
        label="Hardcoded credential assigned to sensitive identifier",
        confidence=0.80,
        severity_hint="High",
        pattern=re.compile(
            r"""(?ix)
            \b(?:
                password|passwd|pwd|db_password|db_pass|secret|secret_key|
                api_key|apikey|access_key|aws_secret_access_key|auth_token|
                jwt_secret|private_key|client_secret|bearer_token
            )\b
            \s*[:=]\s*
            ['"`]([^'"`\r\n]{6,})['"`]
            """
        ),
        value_group=1,
        min_entropy=2.4,
    ),
    _SecretRule(
        rule_id="SEC-BEARER-HEADER",
        secret_type="api_token",
        label="Hardcoded Bearer authorization token detected",
        confidence=0.86,
        severity_hint="High",
        pattern=re.compile(r"""['"`]Bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)['"`]"""),
        value_group=1,
        min_entropy=3.0,
    ),
)


def scan_secrets(source: SourceFile) -> list[RawFinding]:
    """Detect hardcoded secrets in ``source`` without ever exposing secret values."""
    text = source.text
    if not text:
        return []

    findings: list[RawFinding] = []
    seen_line_rule: set[tuple[int, str]] = set()
    lines = text.splitlines()

    for rule in _RULES:
        for match in rule.pattern.finditer(text):
            line_no = line_number_at(text, match.start())
            if (line_no, rule.rule_id) in seen_line_rule:
                continue

            # Ignore pure comment lines for assignment rule to limit noise
            line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            stripped_line = line_text.strip()
            if rule.rule_id == "SEC-ASSIGN-CREDENTIAL" and (
                stripped_line.startswith("#") or stripped_line.startswith("//")
            ):
                continue

            # Skip environment lookups on the same line
            if rule.rule_id == "SEC-ASSIGN-CREDENTIAL" and _ENV_LOOKUP_RE.search(line_text):
                continue

            # Never emit a finding for an already-redacted placeholder token
            full_match = match.group(0)
            if _ALREADY_REDACTED_RE.search(full_match):
                continue

            value = match.group(rule.value_group) if rule.value_group else full_match
            if rule.check_placeholder and _is_placeholder(value):
                continue

            entropy = _shannon_entropy(value)
            if rule.min_entropy > 0.0 and entropy < rule.min_entropy:
                continue

            seen_line_rule.add((line_no, rule.rule_id))
            findings.append(
                RawFinding(
                    file_path=source.path,
                    vuln_type="hardcoded_secret",
                    line_start=line_no,
                    line_end=line_no,
                    source="secret_rules",
                    detection_source=DetectionSource.SAST.value,
                    rule_id=rule.rule_id,
                    message=rule.label,  # strictly descriptive, zero secret value
                    confidence=rule.confidence,
                    severity_hint=rule.severity_hint,
                    evidence=[
                        {
                            "kind": "secret_rule",
                            "rule_id": rule.rule_id,
                            "secret_type": rule.secret_type,
                            "line": line_no,
                            "entropy": round(entropy, 2),
                        }
                    ],
                    attrs={"secret_type": rule.secret_type},
                )
            )

    return findings
