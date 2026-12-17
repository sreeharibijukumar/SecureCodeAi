"""Static-only public GitHub repository archive fetcher (never clones or executes)."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from app.core.config import settings
from app.core.exceptions import IngestionError, PayloadTooLargeError
from app.services.ingestion.safe_archive import SafeArchiveResult, extract_zip_bytes

logger = logging.getLogger(__name__)

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")
_ALLOWED_ARCHIVE_HOSTS = frozenset({"github.com", "api.github.com", "codeload.github.com"})
_REQUEST_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


@dataclass(frozen=True, slots=True)
class ParsedGithubRepo:
    owner: str
    repo: str
    ref: str | None = None

    @property
    def canonical_url(self) -> str:
        base = f"https://github.com/{self.owner}/{self.repo}"
        return f"{base}/tree/{self.ref}" if self.ref else base

    @property
    def api_zipball_url(self) -> str:
        base = f"https://api.github.com/repos/{self.owner}/{self.repo}/zipball"
        return f"{base}/{self.ref}" if self.ref else base


def parse_github_url(url: str) -> ParsedGithubRepo:
    """Strictly validate and parse a public ``https://github.com/<owner>/<repo>`` URL.

    Rejects non-HTTPS schemes, non-GitHub hosts, embedded credentials, query strings,
    fragments, and malformed owner/repo/ref identifiers before any network call.
    """
    if not isinstance(url, str):
        raise IngestionError("GitHub URL must be a string.")
    raw = url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise IngestionError("Invalid GitHub repository URL.")

    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise IngestionError("Only HTTPS GitHub URLs are supported.")
    if parsed.netloc.lower() != "github.com":
        raise IngestionError("Only github.com repository URLs are allowed.")
    if parsed.username or parsed.password or parsed.port:
        raise IngestionError("Credentials and custom ports are not allowed in GitHub URLs.")
    if parsed.query or parsed.fragment:
        raise IngestionError("Query parameters and fragments are not allowed in GitHub URLs.")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise IngestionError("GitHub URL must include both owner and repository name.")

    owner = parts[0]
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    if not _SEGMENT_RE.match(owner) or not _SEGMENT_RE.match(repo):
        raise IngestionError("Invalid GitHub owner or repository name.")
    if repo in {".", ".."} or owner in {".", ".."}:
        raise IngestionError("Invalid GitHub owner or repository name.")

    ref: str | None = None
    if len(parts) == 2:
        ref = None
    elif len(parts) >= 4 and parts[2] == "tree":
        ref = "/".join(parts[3:])
        if ".." in ref or not _REF_RE.match(ref):
            raise IngestionError("Invalid GitHub branch or tag reference.")
    else:
        raise IngestionError("Unsupported GitHub URL path; expected https://github.com/<owner>/<repo>.")

    return ParsedGithubRepo(owner=owner, repo=repo, ref=ref)


def _validate_redirect_host(response: httpx.Response) -> None:
    host = (response.url.host or "").lower()
    if response.url.scheme.lower() != "https" or host not in _ALLOWED_ARCHIVE_HOSTS:
        raise IngestionError("Blocked redirect to untrusted external host during GitHub download.")


def fetch_github_archive(
    url: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[ParsedGithubRepo, SafeArchiveResult]:
    """Download a public GitHub repository archive and extract entries safely.

    Never invokes ``git`` and never executes any downloaded file.
    """
    parsed = parse_github_url(url)
    max_bytes = settings.github_max_archive_mb * 1024 * 1024

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "SecureCodeAI/0.1",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    chunks: list[bytes] = []
    downloaded = 0

    try:
        with httpx.Client(
            timeout=_REQUEST_TIMEOUT,
            follow_redirects=True,
            max_redirects=5,
            headers=headers,
            transport=transport,
        ) as client:
            with client.stream("GET", parsed.api_zipball_url) as resp:
                _validate_redirect_host(resp)
                if resp.status_code == 404:
                    raise IngestionError("GitHub repository or branch not found, or repository is private.")
                if resp.status_code in (401, 403, 429):
                    raise IngestionError("GitHub API access denied or rate limit exceeded.")
                if resp.status_code >= 400:
                    raise IngestionError(f"GitHub download failed with HTTP {resp.status_code}.")

                content_length = resp.headers.get("Content-Length")
                if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                    raise PayloadTooLargeError(
                        f"GitHub archive exceeds the {settings.github_max_archive_mb} MB limit."
                    )

                for chunk in resp.iter_bytes(chunk_size=65536):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise PayloadTooLargeError(
                            f"GitHub archive exceeds the {settings.github_max_archive_mb} MB limit."
                        )
                    chunks.append(chunk)
    except (IngestionError, PayloadTooLargeError):
        raise
    except httpx.TimeoutException as exc:
        logger.warning("Timed out downloading GitHub repository %s/%s", parsed.owner, parsed.repo)
        raise IngestionError("Timed out while downloading GitHub repository archive.") from exc
    except httpx.HTTPError as exc:
        logger.warning("HTTP error downloading GitHub repository %s/%s", parsed.owner, parsed.repo)
        raise IngestionError("Failed to download GitHub repository archive.") from exc

    archive_bytes = b"".join(chunks)
    extracted = extract_zip_bytes(archive_bytes, strip_common_root=True)
    return parsed, extracted
