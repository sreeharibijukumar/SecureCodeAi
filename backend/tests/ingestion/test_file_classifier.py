"""Tests for file classification, language detection, binary exclusion, and normalization."""

from __future__ import annotations

from app.services.ingestion.file_classifier import classify_file


def test_classify_python_source_normalizes_crlf() -> None:
    res = classify_file("app/service.py", b"def a():\r\n    return 1\r\n")
    assert res.language == "python"
    assert res.file_type == "source"
    assert res.category == "source"
    assert res.is_analyzable is True
    assert res.normalized_text == "def a():\n    return 1\n"


def test_classify_sensitive_config_vs_template() -> None:
    env_res = classify_file(".env", b"API_KEY=123456\n")
    assert env_res.category == "sensitive_config"
    assert env_res.requires_human_review is True

    example_res = classify_file(".env.example", b"API_KEY=your_key_here\n")
    assert example_res.category == "config"
    assert example_res.requires_human_review is False


def test_classify_documentation_and_binary_excluded() -> None:
    doc = classify_file("README.md", b"# Hello\n")
    assert doc.file_type == "documentation"
    assert doc.is_analyzable is False

    png = classify_file("logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    assert doc.is_binary is False
    assert png.file_type == "binary"
    assert png.is_binary is True
    assert png.is_analyzable is False
