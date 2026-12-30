"""AEGIS ONE — Stage 7 OpenCTI Threat Intelligence Connector (GraphQL)."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from backend.app.connectors.adapters.http_base import HttpJsonConnector


class OpenCtiConnector(HttpJsonConnector):
    """Hardened GraphQL/HTTP connector for OpenCTI 5.x/6.x."""

    def __init__(
        self,
        *,
        connector_id: str,
        tenant_id: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout_seconds: float = 8.0,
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

    async def get_about(self) -> Dict[str, Any]:
        query = "{ about { version } }"
        _, res = await asyncio.to_thread(self._sync_request, "POST", "/graphql", {"query": query})
        return {"tenant_id": self.tenant_id, "about": res.get("data", {}).get("about", {})}

    async def search_indicators(self, *, search: str, first: int = 25) -> Dict[str, Any]:
        if not search or not search.strip():
            raise ValueError("search term is required")
        if first < 1 or first > 200:
            raise ValueError("first must be between 1 and 200")

        query = (
            "query SearchIndicators($search: String, $first: Int) { "
            "indicators(search: $search, first: $first) { "
            "edges { node { id name pattern pattern_type valid_from confidence } } } }"
        )
        _, res = await asyncio.to_thread(
            self._sync_request,
            "POST",
            "/graphql",
            {"query": query, "variables": {"search": search.strip(), "first": first}},
        )
        edges = res.get("data", {}).get("indicators", {}).get("edges", [])
        indicators: List[Dict[str, Any]] = [
            edge["node"] for edge in edges if isinstance(edge, dict) and isinstance(edge.get("node"), dict)
        ]
        return {
            "tenant_id": self.tenant_id,
            "source_engine": "opencti",
            "count": len(indicators),
            "indicators": indicators,
        }
