"""
AEGIS ONE — Phase 9 Connector Registry
Tenant-isolated registry for connectors with encrypted secret storage and circuit breaker.

Safety invariants:
- Secrets are encrypted/wrapped with PBKDF2-HMAC + XOR/HMAC envelope using settings.AEGIS_SECRET_KEY
- Plaintext secrets are NEVER returned in any API response or model
- SSRFGuard validates base_url on registration
- Circuit breaker opens after 3 consecutive failures for 60s
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from uuid import uuid4

from sqlalchemy import select

from backend.app.connectors.base import ConnectorHealthStatus, SSRFGuard
from backend.app.core.config import settings
from backend.app.db.models.orchestration_orm import OrchConnector
from backend.app.db.session import AsyncSessionLocal
from backend.app.models.orchestration import (
    ConnectorAuthMode,
    ConnectorDomain,
    ConnectorRegistration,
)

logger = logging.getLogger(__name__)

CIRCUIT_BREAKER_THRESHOLD = 3
CIRCUIT_BREAKER_COOLDOWN_SECONDS = 60


def _wrap_secret(plaintext: Optional[str], tenant_id: str) -> Optional[str]:
    """Wrap a connector secret using HMAC-derived keystream; never stores plaintext."""
    if not plaintext:
        return None
    secret_raw = (
        settings.AEGIS_SECRET_KEY.get_secret_value()
        if hasattr(settings.AEGIS_SECRET_KEY, "get_secret_value")
        else str(settings.AEGIS_SECRET_KEY)
    )
    key = hashlib.pbkdf2_hmac(
        "sha256",
        secret_raw.encode("utf-8"),
        f"aegis-conn-{tenant_id}".encode("utf-8"),
        10000,
    )
    raw = plaintext.encode("utf-8")
    # Expand keystream via HMAC-SHA256 counter mode
    out = bytearray()
    counter = 0
    while len(out) < len(raw):
        block = hmac.new(key, counter.to_bytes(4, "big"), hashlib.sha256).digest()
        for b in block:
            if len(out) < len(raw):
                out.append(raw[len(out)] ^ b)
        counter += 1
    tag = hmac.new(key, bytes(out), hashlib.sha256).hexdigest()[:16]
    return f"v1:{tag}:{base64.b64encode(bytes(out)).decode('ascii')}"


class ConnectorRegistry:
    """Manages per-tenant connector registrations, secret rotation, and circuit breakers."""

    def __init__(self) -> None:
        self._circuit_opened_at: Dict[str, datetime] = {}

    async def register(
        self,
        tenant_id: str,
        name: str,
        domain: ConnectorDomain,
        auth_mode: ConnectorAuthMode = ConnectorAuthMode.NONE,
        base_url: Optional[str] = None,
        secret: Optional[str] = None,
        actor_email: str = "system",
    ) -> ConnectorRegistration:
        """Register a new connector for a tenant. Validates URL against SSRF."""
        if base_url:
            SSRFGuard.validate_url(base_url)

        connector_id = str(uuid4())
        wrapped = _wrap_secret(secret, tenant_id)
        now = datetime.utcnow()

        async with AsyncSessionLocal() as session:
            async with session.begin():
                row = OrchConnector(
                    connector_id=connector_id,
                    tenant_id=tenant_id,
                    name=name,
                    domain=domain.value,
                    auth_mode=auth_mode.value,
                    base_url=base_url,
                    is_active=True,
                    is_stub=True,  # Phase 9: stubs only
                    health_status="HEALTHY",
                    last_health_check=now,
                    circuit_breaker_open=False,
                    consecutive_failures=0,
                    secret_ciphertext=wrapped,
                    registered_by=actor_email,
                    registered_at=now,
                )
                session.add(row)

        logger.info("connector_registered", extra={"connector_id": connector_id, "tenant": tenant_id})
        return self._row_to_model(row)

    async def get_connector(self, connector_id: str, tenant_id: str) -> Optional[ConnectorRegistration]:
        """Get a connector by ID — tenant-isolated."""
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchConnector).where(
                    OrchConnector.connector_id == connector_id,
                    OrchConnector.tenant_id == tenant_id,
                )
            )
            row = res.scalar_one_or_none()
        return self._row_to_model(row) if row else None

    async def list_connectors(self, tenant_id: str) -> List[ConnectorRegistration]:
        """List all connectors for a tenant."""
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchConnector)
                .where(OrchConnector.tenant_id == tenant_id)
                .order_by(OrchConnector.registered_at.desc())
            )
            rows = res.scalars().all()
        return [self._row_to_model(r) for r in rows]

    async def rotate_secret(
        self,
        connector_id: str,
        tenant_id: str,
        new_secret: str,
        actor_email: str,
    ) -> ConnectorRegistration:
        """Rotate a connector's secret, replacing the prior ciphertext."""
        wrapped = _wrap_secret(new_secret, tenant_id)
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchConnector).where(
                        OrchConnector.connector_id == connector_id,
                        OrchConnector.tenant_id == tenant_id,
                    )
                )
                row = res.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Connector '{connector_id}' not found for tenant '{tenant_id}'")
                row.secret_ciphertext = wrapped
        logger.info("connector_secret_rotated", extra={"connector_id": connector_id, "actor": actor_email})
        return await self.get_connector(connector_id, tenant_id)  # type: ignore

    async def disable_connector(self, connector_id: str, tenant_id: str, actor_email: str) -> ConnectorRegistration:
        """Disable a connector."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchConnector).where(
                        OrchConnector.connector_id == connector_id,
                        OrchConnector.tenant_id == tenant_id,
                    )
                )
                row = res.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Connector '{connector_id}' not found")
                row.is_active = False
        return await self.get_connector(connector_id, tenant_id)  # type: ignore

    async def record_failure(self, connector_id: str, tenant_id: str) -> ConnectorRegistration:
        """Increment consecutive failures and trip circuit breaker at threshold."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchConnector).where(
                        OrchConnector.connector_id == connector_id,
                        OrchConnector.tenant_id == tenant_id,
                    )
                )
                row = res.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Connector '{connector_id}' not found")
                row.consecutive_failures += 1
                if row.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD:
                    row.circuit_breaker_open = True
                    row.health_status = "CIRCUIT_OPEN"
                    self._circuit_opened_at[connector_id] = datetime.utcnow()
        return await self.get_connector(connector_id, tenant_id)  # type: ignore

    async def health_check_connector(self, connector_id: str, tenant_id: str) -> ConnectorHealthStatus:
        """Perform a stub health check for a connector."""
        conn = await self.get_connector(connector_id, tenant_id)
        if conn is None:
            raise ValueError(f"Connector '{connector_id}' not found for tenant '{tenant_id}'")

        # Check circuit breaker cooldown
        if conn.circuit_breaker_open:
            opened_at = self._circuit_opened_at.get(connector_id)
            if opened_at and (datetime.utcnow() - opened_at) < timedelta(seconds=CIRCUIT_BREAKER_COOLDOWN_SECONDS):
                return ConnectorHealthStatus(healthy=False, status="CIRCUIT_OPEN", detail="Circuit breaker open")
            # Cooldown elapsed — reset
            async with AsyncSessionLocal() as session:
                async with session.begin():
                    res = await session.execute(
                        select(OrchConnector).where(
                            OrchConnector.connector_id == connector_id,
                            OrchConnector.tenant_id == tenant_id,
                        )
                    )
                    row = res.scalar_one_or_none()
                    if row:
                        row.circuit_breaker_open = False
                        row.consecutive_failures = 0
                        row.health_status = "HEALTHY"
                        row.last_health_check = datetime.utcnow()

        return ConnectorHealthStatus(healthy=conn.is_active, status="HEALTHY" if conn.is_active else "DISABLED")

    def _row_to_model(self, row: OrchConnector) -> ConnectorRegistration:
        return ConnectorRegistration(
            connector_id=row.connector_id,
            tenant_id=row.tenant_id,
            name=row.name,
            domain=ConnectorDomain(row.domain),
            auth_mode=ConnectorAuthMode(row.auth_mode),
            base_url=row.base_url,
            is_active=bool(row.is_active),
            is_stub=bool(row.is_stub),
            health_status=row.health_status,
            last_health_check=row.last_health_check,
            circuit_breaker_open=bool(row.circuit_breaker_open),
            consecutive_failures=row.consecutive_failures,
            registered_by=row.registered_by,
            registered_at=row.registered_at,
        )


connector_registry = ConnectorRegistry()
