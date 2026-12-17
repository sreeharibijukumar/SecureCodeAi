"""Tests for safe ZIP extraction: ZIP Slip, ZIP bombs, symlinks, duplicates, and corrupt files."""

from __future__ import annotations

import io
import stat
import zipfile

import pytest

from app.core.exceptions import IngestionError, PayloadTooLargeError
from app.services.ingestion.safe_archive import extract_zip_bytes


def _make_zip(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_valid_zip_extraction_preserves_relative_paths() -> None:
    raw = _make_zip([("src/app.py", b"print('ok')\n"), ("src/utils.py", b"def f(): return 1\n")])
    res = extract_zip_bytes(raw)
    paths = [p for p, _ in res.entries]
    assert paths == ["src/app.py", "src/utils.py"]


def test_invalid_zip_rejected() -> None:
    with pytest.raises(IngestionError, match="valid ZIP"):
        extract_zip_bytes(b"not a zip archive at all")


def test_empty_zip_bytes_rejected() -> None:
    with pytest.raises(IngestionError, match="empty"):
        extract_zip_bytes(b"")


@pytest.mark.parametrize("bad_path", ["../x.py", "a/../../etc/passwd", "/abs/path.py", "C:\\win\\evil.py"])
def test_zip_slip_traversal_rejected(bad_path: str) -> None:
    raw = _make_zip([(bad_path, b"x = 1\n")])
    with pytest.raises(IngestionError):
        extract_zip_bytes(raw)


def test_symlink_in_zip_rejected() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link.py")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(IngestionError, match="Symbolic links"):
        extract_zip_bytes(buf.getvalue())


def test_zip_bomb_ratio_and_size_protection() -> None:
    # 250 KB of zeros compresses to < 500 bytes (> 500:1 ratio)
    bomb_payload = b"0" * (250 * 1024)
    raw = _make_zip([("bomb.txt", bomb_payload)])
    with pytest.raises(PayloadTooLargeError, match="compression ratio|size"):
        extract_zip_bytes(raw, max_ratio=50, max_file_bytes=512 * 1024)


def test_zip_bomb_total_uncompressed_limit() -> None:
    raw = _make_zip([("a.py", b"x = 1\n" * 500), ("b.py", b"y = 2\n" * 500)])
    with pytest.raises(PayloadTooLargeError, match="uncompressed size"):
        extract_zip_bytes(raw, max_uncompressed_bytes=1024)


def test_zip_entry_count_limit() -> None:
    raw = _make_zip([(f"f{i}.py", f"v = {i}\n".encode()) for i in range(12)])
    with pytest.raises(PayloadTooLargeError, match="entries"):
        extract_zip_bytes(raw, max_entries=5)


def test_zip_deduplicates_identical_content() -> None:
    raw = _make_zip([("a.py", b"def same():\n    return 1\n"), ("b.py", b"def same():\n    return 1\n")])
    res = extract_zip_bytes(raw)
    assert len(res.entries) == 1
    assert any("Duplicate content" in item["reason"] for item in res.rejected)
