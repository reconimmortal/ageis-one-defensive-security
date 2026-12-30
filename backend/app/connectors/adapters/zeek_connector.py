"""AEGIS ONE — Stage 7 Zeek NDR Log & HTTP Connector (Defensive Network Telemetry)."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, Iterable, List, Optional, Set

from backend.app.connectors.adapters.http_base import HttpJsonConnector


def map_zeek_severity(log_type: str, record: Dict[str, Any]) -> str:
    """Map Zeek log record attributes to AEGIS ONE severity."""
    if log_type == "notice":
        actions = record.get("actions") or []
        if isinstance(actions, list) and any("DROP" in str(a).upper() for a in actions):
            return "HIGH"
        return "MEDIUM"
    if log_type == "conn" and record.get("conn_state") in {"REJ", "RSTO", "RSTR", "S0"}:
        return "LOW"
    return "INFO"


class ZeekLogParser:
    """Tenant-attributed, deduplicating Zeek JSON-lines log parser."""

    SUPPORTED_LOG_TYPES = {"conn", "dns", "http", "ssl", "notice", "weird"}

    def __init__(self, tenant_id: str) -> None:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")
        self.tenant_id = tenant_id
        self._seen_keys: Set[str] = set()

    def parse_lines(self, lines: Iterable[str], log_type: str = "conn") -> List[Dict[str, Any]]:
        normalized_type = log_type.strip().lower()
        if normalized_type not in self.SUPPORTED_LOG_TYPES:
            raise ValueError(f"Unsupported Zeek log_type: {log_type}")

        events: List[Dict[str, Any]] = []
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                continue

            ts = str(record.get("ts", ""))
            uid = str(record.get("uid", ""))
            dedup_key = f"{normalized_type}|{ts}|{uid}|{record.get('id.orig_h', '')}|{record.get('id.resp_h', '')}"
            if dedup_key in self._seen_keys:
                continue
            self._seen_keys.add(dedup_key)

            events.append(
                {
                    "tenant_id": self.tenant_id,
                    "source_engine": "zeek",
                    "log_type": normalized_type,
                    "uid": uid or None,
                    "src_ip": record.get("id.orig_h"),
                    "src_port": record.get("id.orig_p"),
                    "dest_ip": record.get("id.resp_h"),
                    "dest_port": record.get("id.resp_p"),
                    "proto": record.get("proto"),
                    "note": record.get("note") or record.get("query") or record.get("host"),
                    "severity": map_zeek_severity(normalized_type, record),
                    "timestamp": record.get("ts"),
                }
            )
        return events


class ZeekConnector(HttpJsonConnector):
    """Hardened HTTP/JSON connector for Zeek log-shipper / Broker REST API."""

    def __init__(
        self,
        *,
        connector_id: str,
        tenant_id: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout_seconds: float = 5.0,
        max_retries: int = 2,
        verify_tls: bool = True,
        allow_private_loopback_for_local_engine: bool = False,
    ) -> None:
        super().__init__(
            connector_id=connector_id,
            tenant_id=tenant_id,
            base_url=base_url,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            verify_tls=verify_tls,
            allow_private_loopback_for_local_engine=allow_private_loopback_for_local_engine,
        )
        self._parser = ZeekLogParser(tenant_id=tenant_id)

    async def fetch_logs(self, log_type: str = "conn", limit: int = 100) -> Dict[str, Any]:
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000")
        _, res = await asyncio.to_thread(self._sync_request, "GET", f"/api/v1/zeek/logs/{log_type}?limit={limit}")
        records = res.get("records", [])
        lines = [json.dumps(r) for r in records if isinstance(r, dict)]
        parsed = self._parser.parse_lines(lines, log_type=log_type)
        return {"tenant_id": self.tenant_id, "log_type": log_type, "count": len(parsed), "events": parsed}
