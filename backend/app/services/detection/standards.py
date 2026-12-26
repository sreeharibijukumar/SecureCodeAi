"""Vulnerability catalog mapping internal types to CWE, OWASP Top 10:2025, and CERT-In."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core.enums import Severity


@dataclass(frozen=True, slots=True)
class VulnClass:
    """Metadata describing one supported vulnerability category."""

    key: str
    title: str
    cwe: str
    cwe_name: str
    owasp: str
    default_severity: Severity
    cert_in_section: str
    cert_in_note: str
    description: str

    def cert_in_reference(self) -> dict[str, Any]:
        """Return a provisional section-level CERT-In reference dictionary."""
        return {
            "section": self.cert_in_section,
            "note": self.cert_in_note,
            "provisional": True,
        }


CATALOG: dict[str, VulnClass] = {
    "sql_injection": VulnClass(
        key="sql_injection",
        title="SQL Injection",
        cwe="CWE-89",
        cwe_name="Improper Neutralization of Special Elements used in an SQL Command",
        owasp="A05:2025 - Injection",
        default_severity=Severity.HIGH,
        cert_in_section="CERT-In Secure Coding / OWASP Injection Controls",
        cert_in_note="Provisional section-level mapping: validate inputs and enforce parameterized queries.",
        description="Untrusted input is interpolated or concatenated directly into an SQL statement.",
    ),
    "xss": VulnClass(
        key="xss",
        title="Cross-Site Scripting (XSS)",
        cwe="CWE-79",
        cwe_name="Improper Neutralization of Input During Web Page Generation",
        owasp="A05:2025 - Injection",
        default_severity=Severity.HIGH,
        cert_in_section="CERT-In Web Application Security - Output Encoding",
        cert_in_note="Provisional section-level mapping: apply context-aware output encoding and CSP.",
        description="Untrusted data is rendered into HTML or the DOM without escaping or sanitization.",
    ),
    "command_injection": VulnClass(
        key="command_injection",
        title="OS Command Injection",
        cwe="CWE-78",
        cwe_name="Improper Neutralization of Special Elements used in an OS Command",
        owasp="A05:2025 - Injection",
        default_severity=Severity.CRITICAL,
        cert_in_section="CERT-In Secure Coding - OS Interaction Controls",
        cert_in_note="Provisional section-level mapping: avoid shell execution with untrusted arguments.",
        description="Untrusted input reaches an OS command execution sink or shell invocation.",
    ),
    "path_traversal": VulnClass(
        key="path_traversal",
        title="Path Traversal",
        cwe="CWE-22",
        cwe_name="Improper Limitation of a Pathname to a Restricted Directory",
        owasp="A01:2025 - Broken Access Control",
        default_severity=Severity.HIGH,
        cert_in_section="CERT-In Access Control - File System Containment",
        cert_in_note="Provisional section-level mapping: canonicalize and enforce base-directory containment.",
        description="User-controlled path data may escape an intended directory boundary.",
    ),
    "hardcoded_secret": VulnClass(
        key="hardcoded_secret",
        title="Hardcoded Secret or Credential",
        cwe="CWE-798",
        cwe_name="Use of Hard-coded Credentials",
        owasp="A07:2025 - Authentication Failures",
        default_severity=Severity.HIGH,
        cert_in_section="CERT-In Credential & Secrets Management",
        cert_in_note="Provisional section-level mapping: store secrets in environment variables or a secret manager.",
        description="A secret, API key, token, private key, or password appears embedded in source code.",
    ),
    "weak_crypto": VulnClass(
        key="weak_crypto",
        title="Weak or Broken Cryptography",
        cwe="CWE-327",
        cwe_name="Use of a Broken or Risky Cryptographic Algorithm",
        owasp="A04:2025 - Cryptographic Failures",
        default_severity=Severity.MEDIUM,
        cert_in_section="CERT-In Cryptographic Standards Compliance",
        cert_in_note="Provisional section-level mapping: use modern authenticated ciphers and strong hashes.",
        description="A deprecated or cryptographically weak algorithm, mode, or PRNG is used.",
    ),
    "insecure_deserialization": VulnClass(
        key="insecure_deserialization",
        title="Insecure Deserialization",
        cwe="CWE-502",
        cwe_name="Deserialization of Untrusted Data",
        owasp="A08:2025 - Software or Data Integrity Failures",
        default_severity=Severity.CRITICAL,
        cert_in_section="CERT-In Data Integrity - Safe Serialization",
        cert_in_note="Provisional section-level mapping: replace unsafe deserializers with strict schema-validated JSON.",
        description="Untrusted bytes or text are deserialized with an engine capable of arbitrary object instantiation or code execution.",
    ),
    "ssrf": VulnClass(
        key="ssrf",
        title="Server-Side Request Forgery (SSRF)",
        cwe="CWE-918",
        cwe_name="Server-Side Request Forgery (SSRF)",
        owasp="A01:2025 - Broken Access Control",
        default_severity=Severity.HIGH,
        cert_in_section="CERT-In Network Security - Outbound Request Controls",
        cert_in_note="Provisional section-level mapping: enforce host allowlists and block internal/metadata IPs.",
        description="Untrusted input controls the destination URL of a server-side outbound HTTP request.",
    ),
}

CWE_TO_TYPE: dict[str, str] = {vc.cwe: vc.key for vc in CATALOG.values()}

# Aliases normalized when ingesting external tools (Semgrep, LLM output, etc.)
TYPE_ALIASES: dict[str, str] = {
    "sql_injection": "sql_injection",
    "sqli": "sql_injection",
    "sql-injection": "sql_injection",
    "cwe-89": "sql_injection",
    "xss": "xss",
    "cross_site_scripting": "xss",
    "cross-site-scripting": "xss",
    "cwe-79": "xss",
    "command_injection": "command_injection",
    "cmd_injection": "command_injection",
    "os_command_injection": "command_injection",
    "command-injection": "command_injection",
    "cwe-78": "command_injection",
    "path_traversal": "path_traversal",
    "directory_traversal": "path_traversal",
    "path-traversal": "path_traversal",
    "cwe-22": "path_traversal",
    "hardcoded_secret": "hardcoded_secret",
    "hardcoded_secrets": "hardcoded_secret",
    "hardcoded_credential": "hardcoded_secret",
    "hardcoded_credentials": "hardcoded_secret",
    "secret": "hardcoded_secret",
    "cwe-798": "hardcoded_secret",
    "weak_crypto": "weak_crypto",
    "weak_cryptography": "weak_crypto",
    "broken_crypto": "weak_crypto",
    "cwe-327": "weak_crypto",
    "cwe-328": "weak_crypto",
    "insecure_deserialization": "insecure_deserialization",
    "deserialization": "insecure_deserialization",
    "unsafe_deserialization": "insecure_deserialization",
    "cwe-502": "insecure_deserialization",
    "ssrf": "ssrf",
    "server_side_request_forgery": "ssrf",
    "cwe-918": "ssrf",
}


def normalize_vuln_type(value: str | None) -> str | None:
    """Normalize a vulnerability label or CWE identifier to a catalog key."""
    if not value:
        return None
    cleaned = value.strip().lower().replace(" ", "_")
    if cleaned in CATALOG:
        return cleaned
    if cleaned in TYPE_ALIASES:
        return TYPE_ALIASES[cleaned]
    upper = value.strip().upper()
    if upper in CWE_TO_TYPE:
        return CWE_TO_TYPE[upper]
    for alias, key in TYPE_ALIASES.items():
        if alias.replace("_", "-") == cleaned.replace("_", "-"):
            return key
    return None


def get_vuln_class(vuln_type: str) -> VulnClass:
    """Return the ``VulnClass`` entry for a normalized vulnerability type."""
    normalized = normalize_vuln_type(vuln_type)
    if normalized is None:
        raise KeyError(f"Unsupported vulnerability type: {vuln_type!r}")
    return CATALOG[normalized]


def get_standards_mapping(vuln_type: str) -> dict[str, Any]:
    """Return CWE, OWASP, and provisional CERT-In metadata for a vulnerability type."""
    vc = get_vuln_class(vuln_type)
    return {
        "vulnerability_type": vc.key,
        "title": vc.title,
        "cwe": vc.cwe,
        "cwe_name": vc.cwe_name,
        "owasp": vc.owasp,
        "cert_in": vc.cert_in_reference(),
    }
