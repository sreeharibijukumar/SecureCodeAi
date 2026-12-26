"""Deterministic What/Why/Where/Risk/Fix explanations and remediation guidance."""

from __future__ import annotations

from app.services.detection.standards import CATALOG, normalize_vuln_type

_DETAILS: dict[str, dict[str, str]] = {
    "sql_injection": {
        "what": "SQL Injection occurs when untrusted input is concatenated or formatted directly into an SQL query.",
        "why": "Attackers can inject SQL syntax to bypass authentication, read sensitive rows, modify records, or drop tables.",
        "risk": "Unauthorized data disclosure, privilege escalation, data tampering, and potential database compromise.",
        "fix": "Use parameterized queries (prepared statements) or ORM query builders instead of string interpolation.",
    },
    "xss": {
        "what": "Cross-Site Scripting (XSS) occurs when untrusted data is injected into HTML or DOM sinks without escaping.",
        "why": "Unescaped user input can execute attacker-controlled JavaScript inside victims' browsers.",
        "risk": "Session hijacking, credential theft, unauthorized actions on behalf of users, and UI defacement.",
        "fix": "Apply context-aware output encoding, use safe DOM APIs such as textContent, or sanitize HTML with a strict allowlist.",
    },
    "command_injection": {
        "what": "OS Command Injection occurs when untrusted input reaches a shell or process-execution function.",
        "why": "Shell metacharacters let attackers append or substitute arbitrary operating system commands.",
        "risk": "Full remote code execution under the application's OS privileges and compromise of host data.",
        "fix": "Pass command arguments as a list with shell=False, or replace shell commands with native library APIs and strict allowlists.",
    },
    "path_traversal": {
        "what": "Path Traversal occurs when user-controlled input builds a filesystem path without boundary validation.",
        "why": "Sequences such as '../' or absolute paths allow escaping the intended base directory.",
        "risk": "Unauthorized reading, overwriting, or deletion of sensitive files such as credentials or system configs.",
        "fix": "Canonicalize paths with realpath/resolve, reject traversal segments, and verify the result stays inside the base directory.",
    },
    "hardcoded_secret": {
        "what": "A hardcoded credential, API key, token, or private key appears embedded in source code.",
        "why": "Secrets stored in source control are exposed to everyone with repository access and persist in git history.",
        "risk": "Unauthorized access to cloud infrastructure, APIs, databases, or signing keys.",
        "fix": "Revoke and rotate the exposed credential immediately, then load it from environment variables or a secret manager.",
    },
    "weak_crypto": {
        "what": "A weak or deprecated cryptographic algorithm, cipher mode, or non-cryptographic PRNG is used.",
        "why": "Algorithms like MD5, SHA-1, DES, RC4, and ECB mode are vulnerable to collisions, brute force, or pattern leakage.",
        "risk": "Forged digests, cracked passwords, decrypted traffic, or predictable security tokens.",
        "fix": "Use SHA-256/SHA-512 for integrity, bcrypt/scrypt/Argon2 for passwords, AES-GCM or ChaCha20-Poly1305 for encryption, and CSPRNGs for tokens.",
    },
    "insecure_deserialization": {
        "what": "Untrusted data is passed to a deserializer capable of instantiating arbitrary classes or executing code.",
        "why": "Formats such as Python pickle, unsafe YAML, or Java ObjectInputStream trigger code paths during deserialization.",
        "risk": "Remote code execution, denial of service, or authentication bypass.",
        "fix": "Use safe data-only formats like JSON with schema validation, yaml.safe_load, or strict allowlisted object filters.",
    },
    "ssrf": {
        "what": "Server-Side Request Forgery (SSRF) occurs when untrusted input controls the URL of an outbound server request.",
        "why": "Attackers can force the server to contact internal services, loopback addresses, or cloud metadata endpoints.",
        "risk": "Exposure of internal APIs, cloud IAM credentials, network scanning, and lateral movement.",
        "fix": "Validate URL schemes (https only), enforce an explicit host allowlist, resolve DNS, and block private/loopback/link-local IP ranges.",
    },
}

_RECOMMENDATIONS: dict[str, str] = {
    "sql_injection": (
        "Replace string concatenation or f-strings in SQL queries with parameterized queries / prepared statements "
        "(for example, cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or PreparedStatement in Java)."
    ),
    "xss": (
        "Escape untrusted values before rendering them into HTML, avoid innerHTML/document.write/dangerouslySetInnerHTML "
        "with untrusted input (prefer textContent), and enable a strict Content-Security-Policy."
    ),
    "command_injection": (
        "Avoid invoking a shell with user input. Use subprocess.run([...], shell=False) in Python, ProcessBuilder with "
        "explicit argument arrays in Java, or execFile/spawn with shell: false in Node.js, validating inputs against an allowlist."
    ),
    "path_traversal": (
        "Normalize and resolve the target path against a fixed base directory, reject NUL bytes and '..' segments, "
        "and confirm the resolved path starts within the allowed directory before opening it."
    ),
    "hardcoded_secret": (
        "Rotate the exposed secret immediately, remove it from source code and repository history, and inject it at "
        "runtime via environment variables or a dedicated secrets manager."
    ),
    "weak_crypto": (
        "Replace broken algorithms (MD5, SHA-1, DES, RC4, ECB) with modern standards: AES-256-GCM for encryption, "
        "SHA-256+ for digests, Argon2/bcrypt/scrypt for password hashing, and secrets/crypto.randomBytes for tokens."
    ),
    "insecure_deserialization": (
        "Avoid pickle.loads, marshal.loads, yaml.load (without SafeLoader), and unrestricted Java ObjectInputStream on "
        "untrusted input. Switch to JSON with strict schema validation or safe_load equivalents."
    ),
    "ssrf": (
        "Restrict outbound URLs to an explicit allowlist of approved hosts and https scheme, block loopback/private/"
        "link-local IP ranges (including 169.254.169.254) after DNS resolution, and disable unsafe redirects."
    ),
}


def build_explanation(
    vuln_type: str,
    file_path: str,
    line_start: int,
    line_end: int,
    message: str = "",
) -> dict[str, str]:
    """Build a deterministic What/Why/Where/Risk/Fix dictionary for a finding."""
    normalized = normalize_vuln_type(vuln_type) or vuln_type
    detail = _DETAILS.get(normalized)
    location = f"{file_path}:{line_start}" if line_start == line_end else f"{file_path}:{line_start}-{line_end}"

    if detail is None:
        vc = CATALOG.get(normalized)
        title = vc.title if vc else normalized
        return {
            "what": message or f"Potential {title} issue detected.",
            "why": "This pattern may introduce a security weakness requiring review.",
            "where": location,
            "risk": "Security impact depends on runtime reachability and input control.",
            "fix": "Review the code at this location and apply least-privilege, input validation, and safe APIs.",
        }

    what = detail["what"]
    if message:
        what = f"{what} ({message})"
    return {
        "what": what,
        "why": detail["why"],
        "where": location,
        "risk": detail["risk"],
        "fix": detail["fix"],
    }


def build_recommendation(vuln_type: str) -> str:
    """Return concise remediation guidance for a vulnerability category."""
    normalized = normalize_vuln_type(vuln_type) or vuln_type
    return _RECOMMENDATIONS.get(
        normalized,
        "Review the flagged lines carefully, validate untrusted inputs, and replace risky APIs with safe alternatives.",
    )
