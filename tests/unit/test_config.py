"""Unit tests for Configuration & Environment Management."""

import pytest
from pydantic import SecretStr, ValidationError

from backend.app.core.config import Settings


def test_settings_default_values(monkeypatch):
    """Verify default configuration attributes adhere to security specifications."""
    for var in ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "POSTGRES_SERVER"):
        monkeypatch.delenv(var, raising=False)
    s = Settings(
        _env_file=None,
        AEGIS_SECRET_KEY=SecretStr("test-secret-key-that-is-at-least-64-characters-long-for-phase10b"),
    )
    assert s.AEGIS_PLATFORM_NAME == "AEGIS ONE"
    assert s.AEGIS_API_PREFIX == "/api/v1"
    assert s.AEGIS_REQUIRE_HUMAN_APPROVAL_FOR_REMEDIATION is True
    assert "sqlite+aiosqlite" in s.database_url


def test_settings_secret_key_validation():
    """Verify short secret keys (< 64 chars) are rejected by cryptographic validator."""
    with pytest.raises(ValidationError):
        Settings(AEGIS_SECRET_KEY=SecretStr("too-short"))
    with pytest.raises(ValidationError):
        Settings(AEGIS_SECRET_KEY=SecretStr("test-secret-key-that-is-only-46-chars-long-123"))


def test_settings_redaction():
    """Verify sensitive fields are redacted when exporting safe configuration."""
    s = Settings(
        AEGIS_SECRET_KEY=SecretStr("super-secret-key-that-is-at-least-64-characters-long-and-secure!"),
        POSTGRES_PASSWORD=SecretStr("db-password-12345"),
    )
    safe = s.to_safe_dict()
    assert safe["AEGIS_SECRET_KEY"] == "[REDACTED]"
    assert safe["POSTGRES_PASSWORD"] == "[REDACTED]"
    assert safe["AEGIS_PLATFORM_NAME"] == "AEGIS ONE"
