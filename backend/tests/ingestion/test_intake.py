"""Tests for intake entry points: snippet, uploads, multi-file, ZIP, duplicates, encoding."""

from __future__ import annotations

import io
import zipfile

import pytest

from app.core.config import settings
from app.core.exceptions import IngestionError, PayloadTooLargeError
from app.services.ingestion import intake


def test_from_snippet_valid_python() -> None:
    res = intake.from_snippet("def greet(name):\n    return f'hi {name}'\n", "python")
    assert res.source_type == "snippet"
    assert len(res.files) == 1
    assert res.files[0].path == "snippet.py"
    assert res.files[0].language == "python"
    assert res.files[0].is_supported is True


def test_from_uploads_valid_multiple_files() -> None:
    res = intake.from_uploads(
        [
            ("src/main.py", b"def ok():\n    return True\n"),
            ("web/index.js", b"export function hi() { return 1; }\n"),
        ]
    )
    assert res.source_type == "files"
    assert len(res.files) == 2
    assert {f.language for f in res.files} == {"python", "javascript"}
    assert all(len(f.file_id) == 24 for f in res.files)


def test_from_uploads_rejects_unsupported_executable() -> None:
    with pytest.raises(IngestionError):
        intake.from_uploads([("malware.exe", b"MZ\x90\x00binary")])


def test_from_uploads_rejects_oversized_file() -> None:
    oversized = b"a = 1\n" * ((settings.max_file_kb * 1024 // 6) + 100)
    with pytest.raises(PayloadTooLargeError):
        intake.from_uploads([("huge.py", oversized)])


def test_from_uploads_deduplicates_duplicate_files() -> None:
    content = b"def same():\n    return 42\n"
    res = intake.from_uploads([("a.py", content), ("b.py", content), ("a.py", content)])
    assert len(res.files) == 1
    assert len(res.rejected_files) == 2


def test_from_uploads_handles_malformed_encoding_safely() -> None:
    # Small invalid UTF-8 byte sequence in comment -> decoded safely without crashing
    res_lossy = intake.from_uploads([("weird.py", b"# comment \xff\xfe\ndef f():\n    return 1\n")])
    assert len(res_lossy.files) == 1
    assert res_lossy.files[0].encoding == "utf-8-lossy"
    assert "return 1" in (res_lossy.files[0].text or "")

    # Heavily corrupted / binary bytes masquerading as .py -> excluded safely
    with pytest.raises(IngestionError):
        intake.from_uploads([("corrupt.py", b"\x00\xff\xfe\xfd" * 100)])


def test_from_zip_valid_and_invalid_extension() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", b"x = 1\n")
    res = intake.from_zip(buf.getvalue(), "project.zip")
    assert res.source_type == "zip"
    assert len(res.files) == 1

    with pytest.raises(IngestionError, match=".zip"):
        intake.from_zip(buf.getvalue(), "project.tar")


def test_uploaded_code_is_never_executed(tmp_path) -> None:
    marker = tmp_path / "should_not_exist.txt"
    payload = f"open({str(marker)!r}, 'w').write('executed')\nraise SystemExit(99)\n".encode("utf-8")
    res = intake.from_uploads([("evil.py", payload)])
    assert len(res.files) == 1
    assert not marker.exists()
