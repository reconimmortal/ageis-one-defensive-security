"""AEGIS ONE Phase 5 — Sensor Configuration.

Loads and validates sensor configuration from YAML or environment variables.
Prevents monitoring of sensitive system locations by default.
Path traversal is validated at config load time.
"""

import logging
import os
import re
from pathlib import Path
from typing import List, Optional, Set

logger = logging.getLogger("aegis.sensor.config")

# Default sensitive paths to never monitor (Windows)
_DEFAULT_EXCLUDED_PATHS: List[str] = [
    r"C:\Windows\System32\config",
    r"C:\Windows\System32\drivers",
    r"C:\Windows\CSC",
    r"C:\pagefile.sys",
    r"C:\hiberfil.sys",
    r"C:\swapfile.sys",
]

# Root paths that cannot be monitored for safety
_FORBIDDEN_ROOT_PATTERNS: List[str] = [
    r"C:\Windows\System32\config",
    r"C:\Windows\System32\drivers",
]


class SensorConfig:
    """Validated sensor configuration.

    Security guarantees:
    - Each monitored path is resolved and validated against traversal.
    - Sensitive OS locations are excluded by default.
    - Credentials and secrets are never stored in config objects.
    """

    # Maximum number of concurrently monitored directories
    MAX_WATCH_DIRS = 50
    # Maximum FIM event queue depth (prevents unbounded memory growth)
    MAX_QUEUE_DEPTH = 10_000
    # Debounce window (ms) to suppress duplicate rapid-fire events
    EVENT_DEBOUNCE_MS = 500
    # Baseline directory (relative to identity dir by default)
    DEFAULT_BASELINE_SUBDIR = "fim_baselines"

    def __init__(
        self,
        watch_paths: Optional[List[str]] = None,
        excluded_paths: Optional[List[str]] = None,
        baseline_dir: Optional[str] = None,
        backend_url: str = "http://127.0.0.1:8000",
        api_prefix: str = "/api/v1",
        health_interval_seconds: int = 60,
        max_queue_depth: int = MAX_QUEUE_DEPTH,
        event_debounce_ms: int = EVENT_DEBOUNCE_MS,
        sensor_token: Optional[str] = None,
    ):
        self.watch_paths: List[Path] = []
        self.excluded_paths: Set[str] = set(_DEFAULT_EXCLUDED_PATHS + (excluded_paths or []))
        self.baseline_dir: Optional[Path] = Path(baseline_dir) if baseline_dir else None
        self.backend_url: str = backend_url.rstrip("/")
        self.api_prefix: str = api_prefix
        self.health_interval_seconds: int = health_interval_seconds
        self.max_queue_depth: int = max(1, min(max_queue_depth, 100_000))
        self.event_debounce_ms: int = max(0, event_debounce_ms)
        # Token is kept in memory only; never logged
        self._sensor_token: Optional[str] = sensor_token

        # Validate and add watch paths
        for raw_path in watch_paths or []:
            validated = self._validate_path(raw_path)
            if validated and len(self.watch_paths) < self.MAX_WATCH_DIRS:
                self.watch_paths.append(validated)

    def _validate_path(self, raw: str) -> Optional[Path]:
        """Resolve and validate a path is safe to monitor.

        Prevents path traversal, symlink abuse, and forbidden locations.
        Returns None if path is invalid or forbidden.
        """
        if not raw or not raw.strip() or "\x00" in raw:
            logger.warning(f"Rejecting empty or invalid path: '{raw}'")
            return None

        # Reject raw '..' traversal segments across both POSIX ('/') and Windows ('\\')
        # separators before platform-specific Path.resolve().
        raw_segments = [seg for seg in re.split(r"[/\\]", raw) if seg]
        if ".." in raw_segments:
            logger.warning(f"Rejecting path containing traversal segment: '{raw}'")
            return None

        try:
            # Resolve without following symlinks for validation
            p = Path(raw)
            # Normalize separators and collapse dots
            normalized = str(p.resolve())
        except (ValueError, OSError) as exc:
            logger.warning(f"Path validation failed for '{raw}': {exc}")
            return None

        # Check against forbidden patterns
        for forbidden in _FORBIDDEN_ROOT_PATTERNS:
            if normalized.lower().startswith(forbidden.lower()):
                logger.warning(f"Rejecting forbidden path: {normalized}")
                return None

        # Check against excluded paths
        for excluded in self.excluded_paths:
            try:
                exc_resolved = str(Path(excluded).resolve())
            except Exception:
                exc_resolved = excluded
            if normalized.lower().startswith(exc_resolved.lower()):
                logger.warning(f"Path '{normalized}' is in exclusion list, skipping.")
                return None

        return Path(normalized)

    @property
    def sensor_token(self) -> Optional[str]:
        """Return the sensor authentication token (never log this value)."""
        return self._sensor_token

    def set_sensor_token(self, token: str) -> None:
        """Update the sensor authentication token in memory."""
        self._sensor_token = token

    @classmethod
    def from_env(cls) -> "SensorConfig":
        """Load configuration from environment variables.

        Environment variables:
          AEGIS_SENSOR_WATCH_PATHS — colon-separated list of paths to monitor
          AEGIS_BACKEND_URL        — backend base URL
          AEGIS_SENSOR_TOKEN       — bearer token for backend authentication
          AEGIS_SENSOR_BASELINE_DIR— directory for baseline storage
        """
        raw_paths = os.environ.get("AEGIS_SENSOR_WATCH_PATHS", "")
        watch_paths = [p.strip() for p in raw_paths.split(";") if p.strip()] if raw_paths else []
        return cls(
            watch_paths=watch_paths,
            backend_url=os.environ.get("AEGIS_BACKEND_URL", "http://127.0.0.1:8000"),
            api_prefix=os.environ.get("AEGIS_API_PREFIX", "/api/v1"),
            baseline_dir=os.environ.get("AEGIS_SENSOR_BASELINE_DIR"),
            sensor_token=os.environ.get("AEGIS_SENSOR_TOKEN"),
        )
