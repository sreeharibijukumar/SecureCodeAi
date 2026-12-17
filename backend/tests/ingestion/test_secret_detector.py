"""Tests for pattern, context, and entropy secret detection plus line-preserving redaction."""

from __future__ import annotations

from app.services.ingestion.redactor import redact_content
from app.services.ingestion.secret_detector import detect_secrets


def test_detects_api_key_password_db_uri_and_private_key() -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    sample = (
        f'AWS_KEY = "{fake_aws}"\n'
        f'GITHUB_TOKEN = "{fake_gh}"\n'
        'DB_PASS = "Sup3rS3cretPassw0rd!"\n'
        'DATABASE_URL = "postgresql://admin:Sup3rDBPass99@db.internal:5432/prod"\n'
        'PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----\n'
        "MIIEowIBAAKCAQEA7V5xDummyKeyMaterialLine1\n"
        "MIIEowIBAAKCAQEA7V5xDummyKeyMaterialLine2\n"
        '-----END RSA PRIVATE KEY-----"""\n'
    )
    matches = detect_secrets(sample)
    types = {m.secret_type for m in matches}
    assert "cloud_credential" in types
    assert "access_token" in types
    assert "password" in types
    assert "database_credential" in types
    assert "private_key" in types

    # Ensure raw secrets never appear in public dicts or repr()
    for m in matches:
        assert fake_aws not in repr(m)
        assert fake_gh not in str(m.to_public_dict())
        assert "Sup3rS3cretPassw0rd!" not in str(m.to_public_dict())


def test_high_entropy_string_detection() -> None:
    token = "xK9#mP2$vL8@qR5!zW3^nT7&yB4*cJ6"
    code = f'signing_blob = "{token}"\n'
    matches = detect_secrets(code)
    assert len(matches) >= 1
    redacted = redact_content(code, matches=matches)
    assert token not in redacted.sanitized_text
    assert "[REDACTED_" in redacted.sanitized_text


def test_false_positive_reduction_ignores_placeholders_and_env_lookups() -> None:
    safe_code = (
        'API_KEY = "your_api_key_here"\n'
        'PASSWORD = "changeme"\n'
        'DB_URL = "https://api.example.com/v1/health"\n'
        'SECRET = os.environ.get("APP_SECRET")\n'
        'TOKEN = "${AUTH_TOKEN}"\n'
        'ALREADY = "[REDACTED_API_KEY]"\n'
    )
    matches = detect_secrets(safe_code)
    assert matches == []


def test_line_number_preservation_across_multiline_redaction() -> None:
    code = (
        "line1 = 1\n"
        'key = """-----BEGIN PRIVATE KEY-----\n'
        "ABC123SECRET_BODY_LINE_1\n"
        "ABC123SECRET_BODY_LINE_2\n"
        '-----END PRIVATE KEY-----"""\n'
        "after_line = 42\n"
    )
    res = redact_content(code)
    assert "ABC123SECRET_BODY_LINE_1" not in res.sanitized_text
    assert len(res.sanitized_text.splitlines()) == len(code.splitlines())
    assert res.sanitized_text.splitlines()[-1] == "after_line = 42"
