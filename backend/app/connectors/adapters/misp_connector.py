"""AEGIS ONE — Stage 7 MISP Threat Intelligence Connector."""

from __future__ import annotations

from typing import Any, Dict, Optional

from backend.app.connectors.adapters.http_base import HttpJsonConnector
from backend.app.connectors.base import ConnectorHealthStatus


class MispConnector(HttpJsonConnector):
    """MISP REST API connector for read-only IOC/event ingestion."""

    SUPPORTED_VERSION = "2.4.x"

    def __init__(
        self,
        *,
        connector_id: str,
        tenant_id: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout_seconds: float = 5.0,
        verify_tls: bool = True,
        allow_private_loopback_for_local_engine: bool = False,
    ) -> None:
        super().__init__(
            connector_id=connector_id,
            tenant_id=tenant_id,
            base_url=base_url,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            verify_tls=verify_tls,
            allow_private_loopback_for_local_engine=allow_private_loopback_for_local_engine,
        )

    async def health_check(self) -> ConnectorHealthStatus:
        try:
            status_code, data = await self.request_json(
                "GET",
                "/servers/getVersion",
                extra_headers={"Authorization": self._api_key or ""},
            )
            healthy = 200 <= status_code < 300
            return ConnectorHealthStatus(
                healthy=healthy,
                status="HEALTHY" if healthy else "DEGRADED",
                detail=f"MISP HTTP {status_code}: {data.get('version', 'unknown')}",
            )
        except Exception as exc:
            return ConnectorHealthStatus(healthy=False, status="UNHEALTHY", detail=str(exc))

    def normalize_attribute(self, attr: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize a MISP attribute into AEGIS ONE tenant-attributed IOC."""
        return {
            "tenant_id": self.tenant_id,
            "source_engine": "misp",
            "ioc_type": str(attr.get("type", "unknown")),
            "value": str(attr.get("value", "")),
            "category": str(attr.get("category", "")),
            "to_ids": bool(attr.get("to_ids", False)),
        }
