"""Code intake entry points matching the scans router contracts."""

from __future__ import annotations

import hashlib
from pathlib import PurePosixPath

from app.core.config import settings
from app.core.enums import SourceType
from app.core.exceptions import IngestionError, PayloadTooLargeError
from app.services.ingestion.file_classifier import (
    EXECUTABLE_DISALLOWED_EXTENSIONS,
    classify_file,
    validate_mime_hint,
)
from app.services.ingestion.github_fetcher import fetch_github_archive
from app.services.ingestion.safe_archive import extract_zip_bytes
from app.services.ingestion.types import IntakeFile, IntakeResult
from app.utils.paths import is_ignored_path, normalize_relative_path, sanitize_filename

_SNIPPET_DEFAULTS: dict[str, str] = {
    "python": "snippet.py",
    "java": "Snippet.java",
    "javascript": "snippet.js",
}

_DISALLOWED_MIME_PREFIXES: tuple[str, ...] = (
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-sharedlib",
)


def _stable_file_id(rel_path: str, sha256_hex: str) -> str:
    return hashlib.sha256(f"{rel_path}:{sha256_hex}".encode("utf-8")).hexdigest()[:24]


def _build_intake_file(rel_path: str, data: bytes) -> IntakeFile:
    digest = hashlib.sha256(data).hexdigest()
    file_id = _stable_file_id(rel_path, digest)
    classified = classify_file(rel_path, data)
    return IntakeFile(
        path=rel_path,
        content_bytes=data,
        size=len(data),
        sha256=digest,
        file_id=file_id,
        language=classified.language,
        file_type=classified.file_type,
        category=classified.category,
        text=classified.normalized_text,
        encoding=classified.encoding,
        is_binary=classified.is_binary,
        is_supported=classified.is_analyzable,
        rejection_reason=classified.reason,
    )


def _ingest_entries(
    entries: list[tuple[str, bytes]],
    *,
    source_type: str,
    source_ref: str | None,
    initial_rejected: list[dict[str, str]] | None = None,
    initial_notes: list[str] | None = None,
) -> IntakeResult:
    max_files = settings.max_scan_files
    max_file_bytes = settings.max_file_kb * 1024
    max_total_bytes = settings.max_upload_mb * 1024 * 1024

    if not entries:
        raise IngestionError("No files were provided for scanning.")

    files: list[IntakeFile] = []
    rejected: list[dict[str, str]] = list(initial_rejected or [])
    notes: list[str] = list(initial_notes or [])
    seen_paths: set[str] = set()
    seen_hashes: dict[str, str] = {}
    total_bytes = 0

    for raw_path, data in entries:
        rel_path = normalize_relative_path(raw_path)
        if is_ignored_path(rel_path):
            rejected.append({"path": rel_path, "reason": "Ignored directory or system file"})
            continue

        ext = PurePosixPath(rel_path).suffix.lower()
        mime = validate_mime_hint(rel_path)
        if ext in EXECUTABLE_DISALLOWED_EXTENSIONS or (
            mime and any(mime.startswith(prefix) for prefix in _DISALLOWED_MIME_PREFIXES)
        ):
            rejected.append({"path": rel_path, "reason": "Suspicious executable or binary library rejected"})
            continue

        if len(data) > max_file_bytes:
            if len(entries) == 1:
                raise PayloadTooLargeError(
                    f"'{rel_path}' exceeds the per-file limit of {settings.max_file_kb} KB."
                )
            rejected.append({"path": rel_path, "reason": f"Exceeds per-file limit of {settings.max_file_kb} KB"})
            continue

        total_bytes += len(data)
        if total_bytes > max_total_bytes:
            raise PayloadTooLargeError(f"Total intake size exceeds {settings.max_upload_mb} MB.")

        if rel_path in seen_paths:
            rejected.append({"path": rel_path, "reason": "Duplicate file path"})
            continue

        digest = hashlib.sha256(data).hexdigest()
        if digest in seen_hashes:
            rejected.append({"path": rel_path, "reason": f"Duplicate content of '{seen_hashes[digest]}'"})
            continue

        seen_paths.add(rel_path)
        seen_hashes[digest] = rel_path

        intake_file = _build_intake_file(rel_path, data)
        files.append(intake_file)

        if len(files) > max_files:
            raise PayloadTooLargeError(f"Scan exceeds maximum of {max_files} files.")

    supported_count = sum(1 for f in files if f.is_supported)
    if supported_count == 0:
        if rejected:
            reasons = "; ".join(f"{r['path']}: {r['reason']}" for r in rejected[:3])
            raise IngestionError(f"No supported source or configuration files found ({reasons}).")
        raise IngestionError("No supported source or configuration files found in upload.")

    if rejected:
        notes.append(f"Rejected or deduplicated {len(rejected)} entry/entries during intake.")

    return IntakeResult(
        source_type=source_type,
        source_ref=source_ref,
        files=files,
        rejected_files=rejected,
        notes=notes,
    )


def from_snippet(code: str, language: str, filename: str | None = None) -> IntakeResult:
    """Create a validated ``IntakeResult`` from an inline source-code snippet."""
    if not isinstance(code, str) or not code.strip():
        raise IngestionError("Code snippet cannot be empty.")

    lang = language.strip().lower()
    if lang not in _SNIPPET_DEFAULTS:
        raise IngestionError(f"Unsupported snippet language '{language}'.")

    raw_bytes = code.encode("utf-8")
    max_file_bytes = settings.max_file_kb * 1024
    if len(raw_bytes) > max_file_bytes:
        raise PayloadTooLargeError(f"Snippet exceeds maximum size of {settings.max_file_kb} KB.")

    rel_path = normalize_relative_path(filename) if filename else _SNIPPET_DEFAULTS[lang]
    intake_file = _build_intake_file(rel_path, raw_bytes)
    # Respect explicit snippet language if filename lacked an extension
    if intake_file.language is None:
        intake_file.language = lang
        intake_file.file_type = "source"
        intake_file.category = "source"
        intake_file.is_supported = True
        intake_file.rejection_reason = None

    return IntakeResult(
        source_type=SourceType.SNIPPET.value,
        source_ref=rel_path,
        files=[intake_file],
    )


def from_uploads(items: list[tuple[str, bytes]]) -> IntakeResult:
    """Validate and normalize one or more uploaded ``(filename, bytes)`` items."""
    if not items:
        raise IngestionError("At least one file must be uploaded.")

    ref = sanitize_filename(items[0][0]) if len(items) == 1 else f"{len(items)} files"
    return _ingest_entries(items, source_type=SourceType.FILES.value, source_ref=ref)


def from_zip(data: bytes, filename: str | None = None) -> IntakeResult:
    """Validate and safely extract an uploaded ZIP archive."""
    if filename and PurePosixPath(filename.replace("\\", "/")).suffix.lower() != ".zip":
        raise IngestionError("Uploaded archive must have a .zip extension.")

    max_upload = settings.max_upload_mb * 1024 * 1024
    if len(data) > max_upload:
        raise PayloadTooLargeError(f"Archive exceeds upload limit of {settings.max_upload_mb} MB.")

    extracted = extract_zip_bytes(data)
    ref = sanitize_filename(filename, default="archive.zip")
    return _ingest_entries(
        extracted.entries,
        source_type=SourceType.ZIP.value,
        source_ref=ref,
        initial_rejected=extracted.rejected,
        initial_notes=extracted.notes,
    )


def from_github(url: str) -> IntakeResult:
    """Fetch a public GitHub repository zipball statically and ingest supported files."""
    parsed, extracted = fetch_github_archive(url)
    return _ingest_entries(
        extracted.entries,
        source_type=SourceType.GITHUB.value,
        source_ref=parsed.canonical_url,
        initial_rejected=extracted.rejected,
        initial_notes=extracted.notes,
    )
