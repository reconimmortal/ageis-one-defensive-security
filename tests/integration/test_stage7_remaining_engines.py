"""Stage 7 Integration Tests — Zeek, YARA, ClamAV, and OpenCTI Connectors."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from backend.app.connectors.adapters.clamav_connector import ClamAvConnector
from backend.app.connectors.adapters.opencti_connector import OpenCtiConnector
from backend.app.connectors.adapters.yara_connector import YaraConnector
from backend.app.connectors.adapters.zeek_connector import ZeekConnector, ZeekLogParser


class _RemainingEnginesSimHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/v1/zeek/logs/conn"):
            body = {
                "records": [
                    {
                        "ts": 1733227200.1,
                        "uid": "C12345",
                        "id.orig_h": "10.0.0.10",
                        "id.orig_p": 51234,
                        "id.resp_h": "203.0.113.5",
                        "id.resp_p": 443,
                        "proto": "tcp",
                        "conn_state": "REJ",
                    }
                ]
            }
        elif self.path == "/api/v1/yara/rules":
            body = {"rules": ["ransomware_marker", "webshell_generic"]}
        elif self.path == "/api/v1/clamav/version":
            body = {"version": "ClamAV 1.4.1"}
        elif self.path == "/health":
            body = {"status": "ok"}
        else:
            self.send_response(404)
            self.end_headers()
            return
        self._send_json(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        req = json.loads(raw)

        if self.path == "/api/v1/yara/scan":
            body = {"matches": [{"rule": "webshell_generic", "tags": ["php"]}]}
        elif self.path == "/api/v1/clamav/scan":
            body = {"status": "FOUND", "signature": "Eicar-Signature"}
        elif self.path == "/graphql":
            query = req.get("query", "")
            if "about" in query:
                body = {"data": {"about": {"version": "6.3.0"}}}
            else:
                body = {
                    "data": {
                        "indicators": {
                            "edges": [
                                {
                                    "node": {
                                        "id": "indicator--1",
                                        "name": "203.0.113.5",
                                        "pattern": "[ipv4-addr:value = '203.0.113.5']",
                                        "pattern_type": "stix",
                                        "confidence": 85,
                                    }
                                }
                            ]
                        }
                    }
                }
        else:
            self.send_response(404)
            self.end_headers()
            return
        self._send_json(body)

    def _send_json(self, body: dict) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_zeek_log_parser_dedup_and_tenant_isolation() -> None:
    parser = ZeekLogParser(tenant_id="org-zeek-1")
    line = json.dumps(
        {
            "ts": 1733227200.5,
            "uid": "C999",
            "id.orig_h": "10.0.0.2",
            "id.resp_h": "198.51.100.2",
            "proto": "tcp",
            "actions": ["Notice::ACTION_DROP"],
        }
    )
    events = parser.parse_lines([line, line, "# comment"], log_type="notice")
    assert len(events) == 1
    assert events[0]["tenant_id"] == "org-zeek-1"
    assert events[0]["source_engine"] == "zeek"
    assert events[0]["severity"] == "HIGH"


@pytest.mark.asyncio
async def test_zeek_yara_clamav_opencti_connectors_against_local_http() -> None:
    server = HTTPServer(("127.0.0.1", 0), _RemainingEnginesSimHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"

        zeek = ZeekConnector(
            connector_id="zeek-1",
            tenant_id="org-test-a",
            base_url=base,
            api_key="zeek-secret",
            allow_private_loopback_for_local_engine=True,
        )
        z_logs = await zeek.fetch_logs(log_type="conn", limit=10)
        assert z_logs["tenant_id"] == "org-test-a"
        assert z_logs["count"] == 1
        assert z_logs["events"][0]["severity"] == "LOW"

        yara = YaraConnector(
            connector_id="yara-1",
            tenant_id="org-test-a",
            base_url=base,
            api_key="yara-secret",
            allow_private_loopback_for_local_engine=True,
        )
        rules = await yara.list_rules()
        assert "webshell_generic" in rules["rules"]
        y_scan = await yara.scan_artifact(artifact_name="sample.php", content=b"<?php eval($_POST['x']); ?>")
        assert y_scan["matched"] is True
        assert y_scan["tenant_id"] == "org-test-a"

        clamav = ClamAvConnector(
            connector_id="clamav-1",
            tenant_id="org-test-a",
            base_url=base,
            api_key="clamav-secret",
            allow_private_loopback_for_local_engine=True,
        )
        ver = await clamav.get_version()
        assert "ClamAV" in ver["version"]
        c_scan = await clamav.scan_bytes(filename="eicar.txt", content=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR")
        assert c_scan["infected"] is True
        assert c_scan["signature"] == "Eicar-Signature"

        opencti = OpenCtiConnector(
            connector_id="opencti-1",
            tenant_id="org-test-a",
            base_url=base,
            api_key="opencti-token",
            allow_private_loopback_for_local_engine=True,
        )
        about = await opencti.get_about()
        assert about["about"]["version"] == "6.3.0"
        ind = await opencti.search_indicators(search="203.0.113.5", first=5)
        assert ind["count"] == 1
        assert ind["indicators"][0]["name"] == "203.0.113.5"
    finally:
        server.shutdown()
        server.server_close()
