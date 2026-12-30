"""AEGIS ONE — Stage 7 Suricata EVE-JSON Connector (Defensive NDR Telemetry)."""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Set


def map_suricata_severity(sev: int) -> str:
    """Map Suricata alert.severity (1=High, 2=Medium, 3=Low) to AEGIS ONE severity."""
    if sev == 1:
        return "HIGH"
    if sev == 2:
        return "MEDIUM"
    if sev == 3:
        return "LOW"
    return "INFO"


class SuricataEveParser:
    """Tenant-attributed, deduplicating Suricata EVE-JSON parser."""

    SUPPORTED_VERSION = "7.x"

    def __init__(self, tenant_id: str) -> None:
        self.tenant_id = tenant_id
        self._seen_keys: Set[str] = set()

    def parse_lines(self, lines: Iterable[str]) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                continue
            dedup_key = f"{record.get('timestamp','')}|{record.get('flow_id','')}|{record.get('event_type','')}"
            if dedup_key in self._seen_keys:
                continue
            self._seen_keys.add(dedup_key)

            alert = record.get("alert", {})
            sev = int(alert.get("severity", 4)) if isinstance(alert, dict) else 4
            events.append(
                {
                    "tenant_id": self.tenant_id,
                    "source_engine": "suricata",
                    "event_type": record.get("event_type", "unknown"),
                    "src_ip": record.get("src_ip"),
                    "dest_ip": record.get("dest_ip"),
                    "proto": record.get("proto"),
                    "signature": alert.get("signature") if isinstance(alert, dict) else None,
                    "severity": map_suricata_severity(sev),
                    "timestamp": record.get("timestamp"),
                }
            )
        return events
