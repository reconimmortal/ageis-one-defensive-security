"""AEGIS ONE — Centralized Structured Logging Module.

Provides machine-readable JSON log formatting, correlation ID injection,
and automated redaction of sensitive credentials.
"""

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict

# Sensitive parameter masking patterns (OWASP ASVS Logging Protection)
REDACTION_PATTERNS = [
    re.compile(
        r"(password|passwd|secret|token|api_key|authorization|bearer)\s*[:=]\s*['\"]?([^'\",\s]+)['\"]?", re.IGNORECASE
    ),
]

SENSITIVE_FIELD_NAMES = {
    "password",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "authorization",
    "private_key",
    "credential",
    "mfa_secret",
    # Phase 9 orchestration / connector secrets
    "client_secret",
    "webhook_secret",
    "signing_key",
    "encrypted_secret",
    "secret_ciphertext",
    "api_key_hash",
    "connector_secret",
}


def mask_sensitive_data(val: Any) -> Any:
    """Recursively mask sensitive values in nested dicts, lists, or strings."""
    if isinstance(val, dict):
        return {
            k: ("[REDACTED]" if k.lower() in SENSITIVE_FIELD_NAMES else mask_sensitive_data(v)) for k, v in val.items()
        }
    elif isinstance(val, list):
        return [mask_sensitive_data(item) for item in val]
    elif isinstance(val, str):
        masked = val
        for pattern in REDACTION_PATTERNS:
            masked = pattern.sub(r"\1=[REDACTED]", masked)
        return masked
    return val


class JSONStructuredFormatter(logging.Formatter):
    """Custom logging formatter that serializes records as single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.now(timezone.utc).isoformat()

        log_entry: Dict[str, Any] = {
            "timestamp": timestamp,
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "line": record.lineno,
        }

        # Include request ID / trace ID if present
        if hasattr(record, "request_id"):
            log_entry["request_id"] = record.request_id

        # Include any extra metadata passed via extra={}
        if hasattr(record, "extra_data") and isinstance(record.extra_data, dict):
            log_entry["data"] = record.extra_data

        # Include exception trace if present
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)

        # Apply automated credential redaction
        sanitized_entry = mask_sensitive_data(log_entry)
        return json.dumps(sanitized_entry)


def setup_logging(log_level: str = "INFO", log_format: str = "json") -> logging.Logger:
    """Initialize root and application loggers with secure structured formatting."""
    root_logger = logging.getLogger("aegis")
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    root_logger.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    if log_format.lower() == "json":
        handler.setFormatter(JSONStructuredFormatter())
    else:
        handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s"))

    root_logger.addHandler(handler)
    root_logger.propagate = False
    return root_logger


logger = setup_logging()
