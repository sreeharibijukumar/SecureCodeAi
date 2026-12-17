"""Safe path normalization and containment utilities for untrusted uploads and archives."""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path, PurePosixPath

from app.core.exceptions import IngestionError

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_MAX_PATH_LENGTH = 500
_MAX_SEGMENT_LENGTH = 200

IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "env",
        ".tox",
        "dist",
        "build",
        ".idea",
        ".vscode",
        ".DS_Store",
    }
)

IGNORED_FILE_NAMES: frozenset[str] = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})


def normalize_relative_path(raw_path: str, *, allow_root_strip: bool = False) -> str:
    """Validate and normalize an untrusted relative file path into POSIX form.

    Rejects empty paths, NUL bytes, drive letters, UNC paths, absolute paths,
    and ``..`` traversal segments.
    """
    if not isinstance(raw_path, str):
        raise IngestionError("File path must be a string.")
    if "\x00" in raw_path:
        raise IngestionError("File path contains invalid NUL byte.")

    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        raise IngestionError("File path cannot be empty.")
    if cleaned.startswith("/") or cleaned.startswith("//") or _WINDOWS_DRIVE_RE.match(cleaned):
        raise IngestionError(f"Absolute or drive-qualified paths are not allowed: '{raw_path}'.")

    raw_parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if not raw_parts:
        raise IngestionError("File path resolves to an empty path.")

    for part in raw_parts:
        if part == "..":
            raise IngestionError(f"Path traversal is not allowed: '{raw_path}'.")
        if len(part) > _MAX_SEGMENT_LENGTH:
            raise IngestionError("Path segment exceeds maximum allowed length.")
        if any(ord(ch) < 32 for ch in part):
            raise IngestionError("File path contains control characters.")

    if allow_root_strip and len(raw_parts) > 1:
        raw_parts = raw_parts[1:]

    normalized = posixpath.normpath("/".join(raw_parts))
    if normalized in ("", ".", "..") or normalized.startswith("../") or normalized.startswith("/"):
        raise IngestionError(f"Unsafe file path rejected: '{raw_path}'.")
    if len(normalized) > _MAX_PATH_LENGTH:
        raise IngestionError("Normalized file path exceeds 500 characters.")
    return normalized


def is_ignored_path(rel_path: str) -> bool:
    """Return True if a normalized relative path belongs to VCS/cache/vendor noise."""
    parts = PurePosixPath(rel_path).parts
    if not parts:
        return True
    if any(part in IGNORED_DIR_NAMES for part in parts[:-1]):
        return True
    if parts[-1] in IGNORED_FILE_NAMES:
        return True
    return False


def safe_join(base_dir: Path, relative_path: str) -> Path:
    """Safely join ``relative_path`` under ``base_dir`` without escaping containment."""
    norm = normalize_relative_path(relative_path)
    base_resolved = base_dir.resolve()
    candidate = base_resolved
    for part in PurePosixPath(norm).parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise IngestionError("Symlinks are not permitted inside workspace paths.")
    resolved = candidate.resolve(strict=False)
    if resolved == base_resolved or not resolved.is_relative_to(base_resolved):
        raise IngestionError("Resolved path escapes workspace boundary.")
    return resolved


def sanitize_filename(filename: str | None, default: str = "upload") -> str:
    """Return a safe single basename for logs/source references."""
    if not filename:
        return default
    name = filename.replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    return name[:120] or default


def restrict_permissions(path: Path, *, is_dir: bool = False) -> None:
    """Best-effort restrictive permissions on workspace directories and files."""
    try:
        mode = 0o700 if is_dir else 0o600
        os.chmod(path, mode)
    except OSError:
        # Windows ACLs may ignore POSIX mode bits; workspace isolation still applies.
        pass
