"""Tests for static-only public GitHub intake validation and HTTP error handling."""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest

from app.core.exceptions import IngestionError
from app.services.ingestion.github_fetcher import fetch_github_archive, parse_github_url
from app.services.ingestion.intake import from_github


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://gitlab.com/org/repo",
        "http://github.com/org/repo",
        "https://127.0.0.1/org/repo",
        "https://user:pass@github.com/org/repo",
        "https://github.com/onlyowner",
        "https://github.com/org/repo?token=abc",
        "https://github.com/org/../evil",
        "ftp://github.com/org/repo",
    ],
)
def test_invalid_or_non_github_urls_rejected_without_network(bad_url: str, monkeypatch) -> None:
    def _forbid_network(*_args, **_kwargs):
        raise AssertionError("Network client must not be constructed for invalid URLs")

    monkeypatch.setattr(httpx, "Client", _forbid_network)
    with pytest.raises(IngestionError):
        parse_github_url(bad_url)
    with pytest.raises(IngestionError):
        from_github(bad_url)


def test_valid_github_url_parsing() -> None:
    parsed = parse_github_url("https://github.com/octocat/Hello-World.git")
    assert parsed.owner == "octocat"
    assert parsed.repo == "Hello-World"
    assert parsed.api_zipball_url == "https://api.github.com/repos/octocat/Hello-World/zipball"

    branched = parse_github_url("https://github.com/octocat/Hello-World/tree/main")
    assert branched.ref == "main"
    assert branched.api_zipball_url == "https://api.github.com/repos/octocat/Hello-World/zipball/main"


def test_github_archive_fetch_with_mock_transport() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("octocat-repo-deadbeef/app.py", b"def run():\n    return 42\n")
    zip_bytes = buf.getvalue()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.github.com"
        return httpx.Response(200, content=zip_bytes)

    parsed, extracted = fetch_github_archive(
        "https://github.com/octocat/repo",
        transport=httpx.MockTransport(handler),
    )
    assert parsed.canonical_url == "https://github.com/octocat/repo"
    assert [p for p, _ in extracted.entries] == ["app.py"]


def test_github_404_raises_ingestion_error() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    with pytest.raises(IngestionError, match="not found|private"):
        fetch_github_archive(
            "https://github.com/octocat/missing-repo",
            transport=httpx.MockTransport(handler),
        )
