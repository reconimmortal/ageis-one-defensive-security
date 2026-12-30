"""AEGIS ONE — Stage 7 YARA Scanning Connector (Defensive Artifact Analysis)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from typing import Any, Dict, Optional

from backend.app.connectors.adapters.http_base import HttpJsonConnector

MAX_YARA_PAYLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB


class YaraConnector(HttpJsonConnector):
    """Hardened HTTP/JSON connector for YARA scanning service."""

    def __init__(
        self,
        *,
        connector_id: str,
        tenant_id: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout_seconds: float = 10.0,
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

    async def list_rules(self) -> Dict[str, Any]:
        _, res = await asyncio.to_thread(self._sync_request, "GET", "/api/v1/yara/rules")
        return {"tenant_id": self.tenant_id, "rules": res.get("rules", [])}

    async def scan_artifact(
        self,
        *,
        artifact_name: str,
        content: bytes,
        ruleset: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not artifact_name or not artifact_name.strip():
            raise ValueError("artifact_name is required")
        if not content:
            raise ValueError("content must not be empty")
        if len(content) > MAX_YARA_PAYLOAD_BYTES:
            raise ValueError(f"content exceeds max size of {MAX_YARA_PAYLOAD_BYTES} bytes")

        sha256 = hashlib.sha256(content).hexdigest()
        payload: Dict[str, Any] = {
            "tenant_id": self.tenant_id,
            "artifact_name": artifact_name.strip(),
            "sha256": sha256,
            "content_b64": base64.b64encode(content).decode("ascii"),
        }
        if ruleset:
            payload["ruleset"] = ruleset.strip()

        _, res = await asyncio.to_thread(self._sync_request, "POST", "/api/v1/yara/scan", payload)
        matches = res.get("matches", [])
        return {
            "tenant_id": self.tenant_id,
            "source_engine": "yara",
            "artifact_name": artifact_name.strip(),
            "sha256": sha256,
            "matched": len(matches) > 0,
            "matches": matches,
        }
