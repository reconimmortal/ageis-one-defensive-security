"""Unit tests for Centralized Structured Logging & Credential Masking."""

import json
import logging

from backend.app.core.logging import JSONStructuredFormatter, mask_sensitive_data


def test_mask_sensitive_data_in_dict():
    """Verify recursive masking of sensitive credential keys."""
    payload = {
        "user": "analyst@aegis-one.local",
        "password": "ClearTextPassword123!",
        "token": "dummy-" + "jwt-placeholder",
        "nested": {
            "api_key": "secret-api-key-value",
            "host": "192.168.1.50"
        }
    }
    masked = mask_sensitive_data(payload)
    assert masked["user"] == "analyst@aegis-one.local"
    assert masked["password"] == "[REDACTED]"
    assert masked["token"] == "[REDACTED]"
    assert masked["nested"]["api_key"] == "[REDACTED]"
    assert masked["nested"]["host"] == "192.168.1.50"


def test_json_formatter_serializes_cleanly():
    """Verify JSONStructuredFormatter outputs valid, parseable JSON."""
    formatter = JSONStructuredFormatter()
    record = logging.LogRecord(
        name="aegis.test",
        level=logging.INFO,
        pathname="test.py",
        lineno=10,
        msg="Test event logged",
        args=(),
        exc_info=None,
    )
    output = formatter.format(record)
    parsed = json.loads(output)
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "aegis.test"
    assert parsed["message"] == "Test event logged"
    assert "timestamp" in parsed
