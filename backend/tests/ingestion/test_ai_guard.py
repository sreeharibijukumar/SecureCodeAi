"""Tests for the outbound AI guard ensuring secrets never leave for AI providers."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.exceptions import ConflictError
from app.services.ingestion.ai_guard import assert_safe_for_ai, prepare_ai_payload, sanitize_outbound
from app.services.ingestion.workspace import Workspace


def test_sanitize_outbound_redacts_remaining_secrets() -> None:
    secret = "gsk_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    payload = f'api_key = "{secret}"\n'
    cleaned = sanitize_outbound(payload)
    assert secret not in cleaned
    assert "[REDACTED_" in cleaned


def test_strict_outbound_blocks_unredacted_secrets() -> None:
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    with pytest.raises(ConflictError):
        sanitize_outbound(f'aws = "{secret}"', strict=True)
    with pytest.raises(ConflictError):
        assert_safe_for_ai(f'aws = "{secret}"')


def test_prepare_ai_payload_reads_only_sanitized(tmp_path: Path) -> None:
    ws = Workspace(55, base_dir=tmp_path)
    secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    ws.save_original("app.py", f'KEY = "{secret}"\n')
    ws.save_sanitized("app.py", 'KEY = "[REDACTED_GITHUB_TOKEN]"\n')

    out = prepare_ai_payload(ws, "app.py")
    assert secret not in out
    assert "[REDACTED_GITHUB_TOKEN]" in out
