"""Stage 7 Integration Tests — Wazuh, Suricata EVE-JSON, and MISP Connectors."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from backend.app.connectors.adapters.misp_connector import MispConnector
from backend.app.connectors.adapters.suricata_connector import SuricataEveParser
from backend.app.connectors.adapters.wazuh_connector import WazuhConnector


class _EngineSimHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/manager/info":
            body = {"data": {"version": "v4.9.0"}}
        elif self.path == "/agents":
            body = {"data": {"affected_items": [{"id": "001", "name": "win-host-01", "status": "active"}]}}
        elif self.path == "/servers/getVersion":
            body = {"version": "2.4.199"}
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.mark.asyncio
async def test_wazuh_and_misp_connectors_against_local_http() -> None:
    server = HTTPServer(("127.0.0.1", 0), _EngineSimHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        wazuh = WazuhConnector(
            connector_id="wazuh-1",
            tenant_id="org-test-a",
            base_url=f"http://127.0.0.1:{port}",
            api_token="wazuh-token",
            allow_private_loopback_for_local_engine=True,
        )
        w_health = await wazuh.health_check()
        assert w_health.healthy is True
        assert "v4.9.0" in (w_health.detail or "")

        agents = await wazuh.fetch_agents()
        assert len(agents) == 1
        assert agents[0]["id"] == "001"

        norm = wazuh.normalize_alert(
            {
                "id": "alt-100",
                "timestamp": "2026-12-03T12:00:00Z",
                "rule": {"id": "5710", "level": 12, "description": "Attempt to login using a non-existent user"},
                "agent": {"id": "001", "name": "win-host-01"},
            }
        )
        assert norm["tenant_id"] == "org-test-a"
        assert norm["severity"] == "CRITICAL"

        misp = MispConnector(
            connector_id="misp-1",
            tenant_id="org-test-a",
            base_url=f"http://127.0.0.1:{port}",
            api_key="misp-key",
            allow_private_loopback_for_local_engine=True,
        )
        m_health = await misp.health_check()
        assert m_health.healthy is True
        assert "2.4.199" in (m_health.detail or "")

        ioc = misp.normalize_attribute({"type": "ip-dst", "value": "203.0.113.10", "category": "Network activity", "to_ids": True})
        assert ioc["tenant_id"] == "org-test-a"
        assert ioc["to_ids"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_suricata_eve_parser_dedup_and_normalization() -> None:
    parser = SuricataEveParser(tenant_id="org-test-b")
    line = json.dumps(
        {
            "timestamp": "2026-12-03T12:00:01Z",
            "flow_id": 12345,
            "event_type": "alert",
            "src_ip": "10.0.0.5",
            "dest_ip": "203.0.113.10",
            "proto": "TCP",
            "alert": {"signature": "ET SCAN Potential SSH Scan", "severity": 1},
        }
    )
    events = parser.parse_lines([line, line])  # duplicate line must be deduplicated
    assert len(events) == 1
    assert events[0]["tenant_id"] == "org-test-b"
    assert events[0]["severity"] == "HIGH"
