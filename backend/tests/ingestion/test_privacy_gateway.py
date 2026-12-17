"""Tests for PrivacyGateway separation of original/sanitized files and no secret leakage."""

from __future__ import annotations

import logging
from pathlib import Path

from app.core.enums import SensitiveAction
from app.services.ingestion import intake
from app.services.ingestion.privacy_gateway import process_intake
from app.services.ingestion.workspace import Workspace


def test_privacy_gateway_separates_original_and_sanitized_without_leaking_in_logs(
    tmp_path: Path, caplog
) -> None:
    caplog.set_level(logging.DEBUG)
    secret_val = "ghp_" + "9876543210abcdefghijklmnopqrstuvwxyz"
    src = f'TOKEN = "{secret_val}"\ndef run():\n    return 1\n'.encode("utf-8")

    ingested = intake.from_uploads([("service.py", src)])
    ws = Workspace(101, base_dir=tmp_path)
    result = process_intake(101, ingested, sensitive_action=SensitiveAction.ASK, workspace=ws)

    assert result.redactions_total >= 1
    assert result.requires_decision is False
    assert ws.has_original("service.py")
    assert ws.has_sanitized("service.py")
    assert secret_val in ws.read_original("service.py")
    assert secret_val not in ws.read_sanitized("service.py")
    assert "[REDACTED_" in ws.read_sanitized("service.py")

    # Verify secret never leaked into logs or summary metadata
    assert secret_val not in caplog.text
    assert secret_val not in str(result.privacy_summary)
    assert secret_val not in str(ws.read_metadata())


def test_sensitive_config_ask_policy_pauses_without_exposing_sanitized(tmp_path: Path) -> None:
    db_secret = "postgresql://user:MySecretDbPass123@db.prod:5432/app"
    ingested = intake.from_uploads(
        [
            ("app.py", b"def ok():\n    return 1\n"),
            (".env", f"DATABASE_URL={db_secret}\n".encode("utf-8")),
        ]
    )
    ws = Workspace(102, base_dir=tmp_path)
    result = process_intake(102, ingested, sensitive_action=SensitiveAction.ASK, workspace=ws)

    assert result.requires_decision is True
    assert ws.has_original(".env")
    assert not ws.has_sanitized(".env")
    statuses = {r.path: r.status for r in result.file_records}
    assert statuses[".env"] == "pending_decision"
    assert statuses["app.py"] == "analyzed"
