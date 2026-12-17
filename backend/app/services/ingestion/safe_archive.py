"""Safe ZIP extraction with ZIP Slip, symlink, entry-count, size, and ZIP bomb defenses."""

from __future__ import annotations

import hashlib
import io
import posixpath
import stat
import zipfile
import zlib
from dataclasses import dataclass, field

from app.core.config import settings
from app.core.exceptions import IngestionError, PayloadTooLargeError
from app.utils.paths import is_ignored_path, normalize_relative_path

_READ_CHUNK_BYTES = 64 * 1024


@dataclass(slots=True)
class SafeArchiveResult:
    """Extracted archive entries along with non-fatal skipped items."""

    entries: list[tuple[str, bytes]] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def _detect_common_prefix(raw_names: list[str]) -> str | None:
    """Return a single top-level directory prefix shared by all non-empty entries, if any."""
    top_dirs: set[str] = set()
    for raw in raw_names:
        cleaned = raw.strip().replace("\\", "/").lstrip("/")
        if not cleaned or cleaned.endswith("/"):
            parts = [p for p in cleaned.split("/") if p]
            if parts:
                top_dirs.add(parts[0])
            continue
        parts = [p for p in cleaned.split("/") if p]
        if len(parts) < 2:
            return None
        top_dirs.add(parts[0])
    if len(top_dirs) == 1:
        return next(iter(top_dirs))
    return None


def extract_zip_bytes(
    data: bytes,
    *,
    max_uncompressed_bytes: int | None = None,
    max_entries: int | None = None,
    max_ratio: int | None = None,
    max_file_bytes: int | None = None,
    max_extracted_files: int | None = None,
    strip_common_root: bool = False,
) -> SafeArchiveResult:
    """Validate and safely decompress a ZIP archive in memory without writing to disk.

    Enforces:
    - Valid ZIP structure (rejects corrupt or encrypted archives).
    - Entry count ceiling (``max_zip_entries``).
    - Symlink rejection.
    - Path traversal / ZIP Slip rejection (even before reading compressed stream).
    - Declared & actual streaming compression ratio check (ZIP bomb defense).
    - Declared & actual total uncompressed byte limit (ZIP bomb defense).
    - Duplicate normalized path and content deduplication.
    """
    if not data:
        raise IngestionError("The uploaded archive is empty.")

    total_limit = (
        max_uncompressed_bytes
        if max_uncompressed_bytes is not None
        else settings.max_zip_uncompressed_mb * 1024 * 1024
    )
    entry_limit = max_entries if max_entries is not None else settings.max_zip_entries
    ratio_limit = max_ratio if max_ratio is not None else settings.max_zip_ratio
    per_file_limit = max_file_bytes if max_file_bytes is not None else settings.max_file_kb * 1024
    scan_file_limit = max_extracted_files if max_extracted_files is not None else settings.max_scan_files

    buf = io.BytesIO(data)
    if not zipfile.is_zipfile(buf):
        raise IngestionError("The uploaded file is not a valid ZIP archive.")

    buf.seek(0)
    result = SafeArchiveResult()
    seen_paths: set[str] = set()
    seen_hashes: dict[str, str] = {}
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(buf, mode="r") as zf:
            infos = zf.infolist()
            if len(infos) > entry_limit:
                raise PayloadTooLargeError(
                    f"Archive contains {len(infos)} entries, exceeding the limit of {entry_limit}."
                )

            non_dir_names = [i.filename for i in infos if not i.is_dir()]
            common_root = _detect_common_prefix(non_dir_names) if strip_common_root else None

            declared_total = 0
            for info in infos:
                if _is_symlink(info):
                    raise IngestionError(f"Symbolic links are not allowed in archives: '{info.filename}'.")

                raw_name = info.filename
                # Check traversal BEFORE stripping any common root so `../` never slips through.
                if info.is_dir():
                    if raw_name.strip() and raw_name.strip() != "/":
                        normalize_relative_path(raw_name.rstrip("/\\"))
                    continue

                rel_path = normalize_relative_path(raw_name)
                if common_root and rel_path.startswith(common_root + "/"):
                    rel_path = posixpath.relpath(rel_path, common_root)
                    rel_path = normalize_relative_path(rel_path)

                if info.flag_bits & 0x1:
                    raise IngestionError(f"Encrypted archive entries are not supported: '{rel_path}'.")

                if is_ignored_path(rel_path):
                    result.rejected.append({"path": rel_path, "reason": "Ignored directory or system artifact"})
                    continue

                if info.file_size > per_file_limit:
                    result.rejected.append(
                        {"path": rel_path, "reason": f"File exceeds per-file limit ({per_file_limit // 1024} KB)"}
                    )
                    continue

                declared_total += max(0, info.file_size)
                if declared_total > total_limit:
                    raise PayloadTooLargeError(
                        f"Archive uncompressed size exceeds the {total_limit // (1024 * 1024)} MB limit."
                    )

                if info.file_size > 1024:
                    compressed = max(1, info.compress_size)
                    if (info.file_size / compressed) > ratio_limit:
                        raise PayloadTooLargeError(
                            f"Archive entry '{rel_path}' exceeds maximum compression ratio ({ratio_limit}:1)."
                        )

                if rel_path in seen_paths:
                    result.rejected.append({"path": rel_path, "reason": "Duplicate path in archive"})
                    continue

                # Stream decompression to defeat forged headers in ZIP bombs.
                chunks: list[bytes] = []
                entry_bytes = 0
                compressed_ref = max(1, info.compress_size)
                with zf.open(info, mode="r") as member:
                    while True:
                        chunk = member.read(_READ_CHUNK_BYTES)
                        if not chunk:
                            break
                        entry_bytes += len(chunk)
                        total_uncompressed += len(chunk)
                        if total_uncompressed > total_limit:
                            raise PayloadTooLargeError(
                                f"Archive uncompressed size exceeds the {total_limit // (1024 * 1024)} MB limit."
                            )
                        if entry_bytes > per_file_limit:
                            raise PayloadTooLargeError(
                                f"Archive entry '{rel_path}' exceeds per-file size limit."
                            )
                        if entry_bytes > 1024 and (entry_bytes / compressed_ref) > ratio_limit:
                            raise PayloadTooLargeError(
                                f"Archive entry '{rel_path}' exceeds compression ratio limit ({ratio_limit}:1)."
                            )
                        chunks.append(chunk)

                content = b"".join(chunks)
                digest = hashlib.sha256(content).hexdigest()
                if digest in seen_hashes:
                    result.rejected.append(
                        {"path": rel_path, "reason": f"Duplicate content of '{seen_hashes[digest]}'"}
                    )
                    continue

                seen_paths.add(rel_path)
                seen_hashes[digest] = rel_path
                result.entries.append((rel_path, content))

                if len(result.entries) > scan_file_limit:
                    raise PayloadTooLargeError(
                        f"Archive contains more than {scan_file_limit} files."
                    )

    except (IngestionError, PayloadTooLargeError):
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
        raise IngestionError("Malformed or corrupted ZIP archive.") from exc
    except RuntimeError as exc:
        raise IngestionError("Unsupported or encrypted ZIP archive.") from exc

    if result.rejected:
        result.notes.append(f"Skipped {len(result.rejected)} archive item(s) during validation/deduplication.")
    return result
