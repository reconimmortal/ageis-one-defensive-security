"""AEGIS ONE — Stage 7 Wazuh Manager API v4.x Connector (Defensive Telemetry)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.app.connectors.adapters.http_base import HttpJsonConnector
from backend.app.connectors.base import ConnectorHealthStatus


def map_wazuh_level_to_severity(level: int) -> str:
    """Map Wazuh rule level (0-15) to canonical AEGIS ONE severity."""
    if level >= 12:
        return "CRITICAL"
    if level >= 8:
        return "HIGH"
    if level >= 5:
        return "MEDIUM"
    if level >= 3:
        return "LOW"
    return "INFO"


class WazuhConnector(HttpJsonConnector):
    """Wazuh Manager REST API v4.x connector for read-only telemetry & agent health."""

    SUPPORTED_VERSION = "4.x"

    def __init__(
        self,
        *,
        connector_id: str,
        tenant_id: str,
        base_url: str,
        api_token: Optional[str] = None,
        timeout_seconds: float = 5.0,
        verify_tls: bool = True,
        allow_private_loopback_for_local_engine: bool = False,
    ) -> None:
        super().__init__(
            connector_id=connector_id,
            tenant_id=tenant_id,
            base_url=base_url,
            api_key=api_token,
            timeout_seconds=timeout_seconds,
            verify_tls=verify_tls,
            allow_private_loopback_for_local_engine=allow_private_loopback_for_local_engine,
        )

    async def health_check(self) -> ConnectorHealthStatus:
        try:
            status_code, data = await self.request_json("GET", "/manager/info")
            healthy = 200 <= status_code < 300
            return ConnectorHealthStatus(
                healthy=healthy,
                status="HEALTHY" if healthy else "DEGRADED",
                detail=f"Wazuh API HTTP {status_code}: {data.get('data', {}).get('version', 'unknown')}",
            )
        except Exception as exc:
            return ConnectorHealthStatus(healthy=False, status="UNHEALTHY", detail=str(exc))

    def normalize_alert(self, raw_alert: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize a Wazuh alert into AEGIS ONE tenant-attributed event format."""
        rule = raw_alert.get("rule", {})
        level = int(rule.get("level", 0))
        return {
            "tenant_id": self.tenant_id,
            "source_engine": "wazuh",
            "external_id": str(raw_alert.get("id", "")),
            "rule_id": str(rule.get("id", "")),
            "title": str(rule.get("description", "Wazuh Security Event")),
            "severity": map_wazuh_level_to_severity(level),
            "agent_id": str(raw_alert.get("agent", {}).get("id", "")),
            "agent_name": str(raw_alert.get("agent", {}).get("name", "")),
            "timestamp": raw_alert.get("timestamp"),
        }

    async def fetch_agents(self) -> List[Dict[str, Any]]:
        """Fetch registered Wazuh agents (read-only)."""
        _, data = await self.request_json("GET", "/agents")
        items = data.get("data", {}).get("affected_items", [])
        return items if isinstance(items, list) else []
