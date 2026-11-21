"""Unit tests for Configuration & Environment Management."""

import pytest
from pydantic import SecretStr, ValidationError

from backend.app.core.config import Settings


def test_settings_default_values():
    """Verify default configuration attributes adhere to security specifications."""
    s = Settings(
        AEGIS_SECRET_KEY=SecretStr("test-secret-key-that-is-at-least-32-chars-long"),
    )
    assert s.AEGIS_PLATFORM_NAME == "AEGIS ONE"
    assert s.AEGIS_API_PREFIX == "/api/v1"
    assert s.AEGIS_REQUIRE_HUMAN_APPROVAL_FOR_REMEDIATION is True
    assert "sqlite+aiosqlite" in s.database_url


def test_settings_secret_key_validation():
    """Verify short secret keys are rejected by cryptographic validator."""
    with pytest.raises(ValidationError):
        Settings(AEGIS_SECRET_KEY=SecretStr("too-short"))


def test_settings_redaction():
    """Verify sensitive fields are redacted when exporting safe configuration."""
    s = Settings(
        AEGIS_SECRET_KEY=SecretStr("super-secret-key-that-is-very-long-and-secure"),
        POSTGRES_PASSWORD=SecretStr("db-password-12345"),
    )
    safe = s.to_safe_dict()
    assert safe["AEGIS_SECRET_KEY"] == "[REDACTED]"
    assert safe["POSTGRES_PASSWORD"] == "[REDACTED]"
    assert safe["AEGIS_PLATFORM_NAME"] == "AEGIS ONE"
