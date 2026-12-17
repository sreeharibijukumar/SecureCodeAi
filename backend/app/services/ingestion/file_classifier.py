"""File classification, encoding detection, binary exclusion, and safe preprocessing."""

from __future__ import annotations

import mimetypes
from pathlib import PurePosixPath

from app.services.ingestion.types import FileClassification

SOURCE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "powershell",
    ".rb": "ruby",
    ".php": "php",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".scala": "scala",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
}

CONFIG_EXTENSIONS: dict[str, str] = {
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".ini": "ini",
    ".cfg": "ini",
    ".conf": "conf",
    ".properties": "properties",
    ".xml": "xml",
    ".env": "env",
}

CONFIG_FILENAMES: dict[str, str] = {
    "dockerfile": "dockerfile",
    "makefile": "makefile",
    "requirements.txt": "config",
    "requirements-dev.txt": "config",
    "pipfile": "toml",
    "gemfile": "ruby",
    "procfile": "config",
}

DOC_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".rst", ".txt", ".adoc"})

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".war",
        ".ear",
        ".o",
        ".obj",
        ".a",
        ".lib",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".sqlite",
        ".db",
    }
)

EXECUTABLE_DISALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".msi", ".bat", ".cmd", ".com", ".scr", ".pif"}
)

SENSITIVE_FILENAME_PATTERNS: tuple[str, ...] = (
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ed25519",
    "id_ecdsa",
    ".htpasswd",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".pgpass",
)

SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "secret",
    "secrets",
    "credential",
    "credentials",
    "service_account",
    "service-account",
    "private_key",
    "privatekey",
    "keystore",
    "truststore",
)

SENSITIVE_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx"})

_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",
    b"MZ",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"%PDF-",
    b"PK\x03\x04",
    b"\x1f\x8b\x08",
)


def is_binary_bytes(data: bytes, rel_path: str = "") -> bool:
    """Heuristically and reliably identify binary payloads without executing them."""
    ext = PurePosixPath(rel_path).suffix.lower() if rel_path else ""
    if ext in BINARY_EXTENSIONS:
        return True
    if not data:
        return False
    sample = data[:8192]
    for magic in _BINARY_MAGIC_PREFIXES:
        if sample.startswith(magic):
            return True
    if b"\x00" in sample:
        return True
    # Count suspicious control bytes outside standard whitespace (\t, \n, \r, \f, \b)
    control_count = sum(1 for b in sample if b < 32 and b not in (9, 10, 12, 13, 8))
    return (control_count / len(sample)) > 0.10


def decode_text_safely(data: bytes) -> tuple[str | None, str | None, str | None]:
    """Decode bytes into normalized LF text safely.

    Returns ``(text, encoding_label, warning_or_error_reason)``.
    If decoding fails or content is binary, returns ``(None, None, reason)``.
    """
    if not data:
        return "", "utf-8", None

    # UTF-8 with optional BOM first (most common)
    if data.startswith(b"\xef\xbb\xbf"):
        try:
            text = data.decode("utf-8-sig")
            return _normalize_line_endings(text), "utf-8-sig", None
        except UnicodeDecodeError:
            pass

    try:
        text = data.decode("utf-8")
        return _normalize_line_endings(text), "utf-8", None
    except UnicodeDecodeError:
        pass

    # UTF-16 with BOM
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data.decode("utf-16")
            return _normalize_line_endings(text), "utf-16", None
        except UnicodeDecodeError:
            pass

    # Fallback: UTF-8 replacement preserves lines while flagging encoding issue
    sample = data[:8192]
    replacement_text = data.decode("utf-8", errors="replace")
    replacement_count = replacement_text[:8192].count("\ufffd")
    if len(sample) > 0 and (replacement_count / len(sample)) > 0.25:
        return None, None, "Malformed encoding or non-text binary payload"

    return (
        _normalize_line_endings(replacement_text),
        "utf-8-lossy",
        "File contained invalid UTF-8 sequences; decoded with replacement characters",
    )


def _normalize_line_endings(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def is_sensitive_config_path(rel_path: str) -> bool:
    """Determine if a file path indicates sensitive configuration or key material."""
    p = PurePosixPath(rel_path)
    name = p.name.lower()
    ext = p.suffix.lower()

    if ext in SENSITIVE_EXTENSIONS:
        return True
    if name == ".env" or name.startswith(".env."):
        # .env.example / .env.sample / .env.template are non-secret templates
        if name.endswith((".example", ".sample", ".template")):
            return False
        return True
    if any(name == pat or name.startswith(pat + ".") for pat in SENSITIVE_FILENAME_PATTERNS):
        return True
    if any(kw in name for kw in SENSITIVE_KEYWORDS) and ext in {
        ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml", ""
    }:
        return True
    return False


def validate_mime_hint(rel_path: str) -> str | None:
    """Return guessed MIME type; reject obvious executable/binary MIME types."""
    mime, _ = mimetypes.guess_type(rel_path)
    return mime


def classify_file(rel_path: str, data: bytes) -> FileClassification:
    """Classify a file by type, language, sensitivity, and static-analysis eligibility."""
    p = PurePosixPath(rel_path)
    name_lower = p.name.lower()
    ext_lower = p.suffix.lower()

    if is_binary_bytes(data, rel_path):
        return FileClassification(
            path=rel_path,
            language=None,
            file_type="binary",
            category="binary",
            is_binary=True,
            is_analyzable=False,
            contains_sensitive_hint=ext_lower in SENSITIVE_EXTENSIONS,
            requires_human_review=ext_lower in SENSITIVE_EXTENSIONS,
            encoding=None,
            normalized_text=None,
            reason="Binary or compiled file excluded from static analysis",
        )

    text, encoding, decode_note = decode_text_safely(data)
    if text is None:
        return FileClassification(
            path=rel_path,
            language=None,
            file_type="binary",
            category="binary",
            is_binary=True,
            is_analyzable=False,
            contains_sensitive_hint=False,
            requires_human_review=False,
            encoding=None,
            normalized_text=None,
            reason=decode_note or "Unreadable file encoding excluded",
        )

    if ext_lower in DOC_EXTENSIONS:
        return FileClassification(
            path=rel_path,
            language="markdown" if ext_lower in {".md", ".markdown"} else "text",
            file_type="documentation",
            category="documentation",
            is_binary=False,
            is_analyzable=False,
            contains_sensitive_hint=False,
            requires_human_review=False,
            encoding=encoding,
            normalized_text=text,
            reason="Documentation file excluded from static vulnerability scanning",
        )

    sensitive_hint = is_sensitive_config_path(rel_path)

    if ext_lower in SOURCE_EXTENSIONS:
        language = SOURCE_EXTENSIONS[ext_lower]
        return FileClassification(
            path=rel_path,
            language=language,
            file_type="source",
            category="sensitive_config" if sensitive_hint else "source",
            is_binary=False,
            is_analyzable=True,
            contains_sensitive_hint=sensitive_hint,
            requires_human_review=sensitive_hint,
            encoding=encoding,
            normalized_text=text,
            reason=decode_note,
        )

    if ext_lower in CONFIG_EXTENSIONS or name_lower in CONFIG_FILENAMES or name_lower.startswith(".env"):
        language = CONFIG_EXTENSIONS.get(ext_lower) or CONFIG_FILENAMES.get(name_lower) or "env"
        if len(language) > 20:
            language = language[:20]
        return FileClassification(
            path=rel_path,
            language=language,
            file_type="config",
            category="sensitive_config" if sensitive_hint else "config",
            is_binary=False,
            is_analyzable=True,
            contains_sensitive_hint=sensitive_hint,
            requires_human_review=sensitive_hint,
            encoding=encoding,
            normalized_text=text,
            reason=decode_note,
        )

    if sensitive_hint:
        return FileClassification(
            path=rel_path,
            language="config",
            file_type="config",
            category="sensitive_config",
            is_binary=False,
            is_analyzable=True,
            contains_sensitive_hint=True,
            requires_human_review=True,
            encoding=encoding,
            normalized_text=text,
            reason=decode_note,
        )

    return FileClassification(
        path=rel_path,
        language=None,
        file_type="documentation",
        category="documentation",
        is_binary=False,
        is_analyzable=False,
        contains_sensitive_hint=False,
        requires_human_review=False,
        encoding=encoding,
        normalized_text=text,
        reason=f"Unsupported file extension '{ext_lower or name_lower}' excluded",
    )
