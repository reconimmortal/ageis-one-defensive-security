"""Stage 6 Integration Tests — Real HTTP/JSON Connector Architecture."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from backend.app.connectors.adapters.http_base import HttpJsonConnector, redact_secrets
from backend.app.connectors.base import SSRFBlockedError


class _TestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok"}).encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.mark.asyncio
async def test_http_json_connector_live_loopback_health_and_ssrf() -> None:
    server = HTTPServer(("127.0.0.1", 0), _TestHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HttpJsonConnector(
            connector_id="conn-stage6-test",
            tenant_id="org-stage6-test",
            base_url=f"http://127.0.0.1:{port}",
            api_key="SuperSecretApiKey999",
            allow_private_loopback_for_local_engine=True,
        )
        health = await conn.health_check()
        assert health.healthy is True
        assert health.detail is not None and "200" in health.detail

        dry = await conn.dry_run_step("READ_SIEM_CONTEXT", {"window": "1h"})
        assert dry.is_simulated is True
        assert dry.would_affect["tenant_id"] == "org-stage6-test"

        # SSRF guard must block cloud metadata IP even when loopback is allowed
        ssrf_conn = HttpJsonConnector(
            connector_id="conn-ssrf",
            tenant_id="org-stage6-test",
            base_url="http://169.254.169.254",
            allow_private_loopback_for_local_engine=True,
        )
        with pytest.raises(SSRFBlockedError):
            await ssrf_conn.request_json("GET", "/latest/meta-data/")
    finally:
        server.shutdown()
        server.server_close()


def test_secret_redaction() -> None:
    raw = "Auth failed for token SuperSecretApiKey999 on host"
    assert "SuperSecretApiKey999" not in redact_secrets(raw, ["SuperSecretApiKey999"])
    assert "***REDACTED***" in redact_secrets(raw, ["SuperSecretApiKey999"])
