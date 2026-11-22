"""AEGIS ONE Phase 5 — Sensor-to-Backend Communications.

Handles authenticated HTTPS communication between the endpoint sensor
and the AEGIS ONE central management platform.

Security controls:
- Bearer token authentication on every request.
- Token is never logged.
- TLS verification enabled by default.
- Retry with bounded backoff.
- Request timeout enforced.
"""

import json
import logging
import time
from typing import Any, Dict, Optional, Tuple
from urllib import error as urllib_error
from urllib import request as urllib_request

logger = logging.getLogger("aegis.sensor.comms")

# Request timeout in seconds
REQUEST_TIMEOUT = 10
# Max retry attempts
MAX_RETRIES = 3
# Initial retry delay (doubles with each attempt)
RETRY_BASE_DELAY = 1.0


class SensorCommsClient:
    """HTTP client for sensor-to-backend communication.

    Uses only stdlib urllib to avoid external dependencies.
    All requests include Bearer authentication.
    """

    def __init__(
        self,
        backend_url: str,
        api_prefix: str,
        sensor_token: Optional[str] = None,
        timeout: int = REQUEST_TIMEOUT,
        verify_tls: bool = True,
    ):
        self._base = backend_url.rstrip("/") + api_prefix
        self._sensor_token: Optional[str] = sensor_token
        self._timeout = timeout
        self._verify_tls = verify_tls

    def set_token(self, token: str) -> None:
        """Update the authentication token (never log it)."""
        self._sensor_token = token

    def _make_headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "AEGIS-ONE-Sensor/1.0",
        }
        if self._sensor_token:
            headers["Authorization"] = f"Bearer {self._sensor_token}"
        return headers

    def _do_request(
        self,
        method: str,
        endpoint: str,
        payload: Optional[Dict] = None,
    ) -> Tuple[int, Optional[Dict]]:
        """Execute an HTTP request with retry logic.

        Returns (status_code, response_body_dict).
        status_code = -1 on network/connection failure.
        """
        url = f"{self._base}{endpoint}"
        body: Optional[bytes] = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")

        last_error: Optional[str] = None
        delay = RETRY_BASE_DELAY

        for attempt in range(MAX_RETRIES):
            try:
                req = urllib_request.Request(
                    url,
                    data=body,
                    headers=self._make_headers(),
                    method=method,
                )
                with urllib_request.urlopen(req, timeout=self._timeout) as resp:
                    status = resp.status
                    try:
                        resp_body = json.loads(resp.read().decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        resp_body = None
                    return status, resp_body

            except urllib_error.HTTPError as exc:
                # HTTP error responses (4xx/5xx) — do not retry 4xx
                try:
                    resp_body = json.loads(exc.read().decode("utf-8"))
                except Exception:
                    resp_body = None
                if exc.code < 500:
                    logger.warning(
                        f"Backend returned {exc.code} for {method} {endpoint}"
                    )
                    return exc.code, resp_body
                last_error = f"HTTP {exc.code}"
                logger.warning(f"Server error on attempt {attempt+1}: {exc.code}")

            except (urllib_error.URLError, OSError) as exc:
                last_error = str(exc)
                logger.warning(f"Network error on attempt {attempt+1}: {exc}")

            if attempt < MAX_RETRIES - 1:
                time.sleep(delay)
                delay = min(delay * 2, 30.0)

        logger.error(
            f"All {MAX_RETRIES} attempts failed for {method} {endpoint}: {last_error}"
        )
        return -1, None

    def register_endpoint(self, identity_dict: Dict[str, Any]) -> Tuple[bool, str]:
        """Register this endpoint with the central platform.

        Returns (success, message).
        """
        status, body = self._do_request("POST", "/endpoints/register", payload=identity_dict)
        if status in (200, 201):
            return True, "Endpoint registered successfully."
        elif status == 409:
            return True, "Endpoint already registered."
        elif status == 401:
            return False, "Authentication failed — check sensor token."
        elif status == 403:
            return False, "Authorization denied — insufficient privileges."
        elif status == -1:
            return False, "Network error — could not reach backend."
        return False, f"Unexpected response: {status}"

    def push_events(self, events: list) -> Tuple[bool, str]:
        """Push a batch of FIM events to the central platform.

        Returns (success, message).
        """
        payload = {"events": events}
        status, body = self._do_request("POST", "/endpoints/events", payload=payload)
        if status in (200, 201, 202):
            return True, f"Events accepted (count={len(events)})"
        elif status == 401:
            return False, "Authentication failed."
        elif status == 403:
            return False, "Authorization denied."
        elif status == -1:
            return False, "Network error."
        return False, f"Unexpected response: {status}"

    def push_health(self, health_data: Dict[str, Any]) -> Tuple[bool, str]:
        """Push sensor health metrics to the central platform."""
        status, _ = self._do_request("POST", "/endpoints/health", payload=health_data)
        if status in (200, 201, 202):
            return True, "Health report accepted."
        elif status == -1:
            return False, "Network error."
        return False, f"Unexpected response: {status}"

    def get_config(self) -> Tuple[bool, Optional[Dict]]:
        """Fetch current sensor configuration from the central platform."""
        status, body = self._do_request("GET", "/endpoints/config")
        if status == 200:
            return True, body
        elif status == 401:
            return False, None
        return False, None
