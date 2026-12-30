"""AEGIS ONE — DOM-N Enterprise & Fleet Management Service.

Tenant-scoped, advisory central-plane fleet inventory and posture summary.
Performs no autonomous device control, provisioning, or remote execution;
all consequential operations require explicit human approval.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.fleet_orm import FleetNodeORM
from backend.app.db.session import set_rls_tenant
from backend.app.services.app_security_service import redact_secrets


class PlatformType(str, Enum):
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    CLOUD = "cloud"
    CONTAINER = "container"
    OTHER = "other"


PostureStatus = Literal["healthy", "degraded", "non_compliant", "offline"]

_POSTURE_MAP: dict[str, PostureStatus] = {
    "healthy": "healthy",
    "degraded": "degraded",
    "non_compliant": "non_compliant",
    "offline": "offline",
    "compliant": "healthy",
}


def _normalize_posture_status(value: str) -> PostureStatus:
    norm = (value or "").strip().lower()
    if norm in _POSTURE_MAP:
        return _POSTURE_MAP[norm]
    raise ValueError(f"Invalid posture_status: {value}")


class FleetNodeRegisterRequest(BaseModel):
    """Input payload to register or update a fleet node inventory snapshot."""

    hostname: str = Field(min_length=1, max_length=256)
    platform: PlatformType = PlatformType.LINUX
    agent_version: str = Field(default="1.0.0", max_length=64)
    posture_status: PostureStatus = "healthy"
    notes: str = Field(default="", max_length=1024)


class FleetNodeRecord(BaseModel):
    """Persisted DOM-N fleet node inventory record."""

    node_id: str
    tenant_id: str
    hostname: str
    platform: PlatformType
    agent_version: str
    posture_status: PostureStatus
    approval_gate: str
    notes: str
    last_seen_at: datetime


class FleetSummary(BaseModel):
    """Tenant-scoped fleet posture summary."""

    tenant_id: str
    total_nodes: int
    by_platform: dict[str, int]
    by_posture: dict[str, int]


class FleetService:
    """Tenant-scoped, advisory DOM-N Enterprise & Fleet Management service."""

    async def register_node_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: FleetNodeRegisterRequest,
    ) -> FleetNodeRecord:
        """Register a fleet node inventory snapshot scoped to tenant_id."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        node_id = f"node-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        safe_notes = redact_secrets(request_data.notes)

        row = FleetNodeORM(
            node_id=node_id,
            tenant_id=tenant_id,
            hostname=request_data.hostname.strip(),
            platform=request_data.platform.value,
            agent_version=request_data.agent_version,
            posture_status=request_data.posture_status,
            approval_gate="human_approval_required",
            notes=safe_notes,
            last_seen_at=now,
        )
        db.add(row)
        await db.flush()

        return FleetNodeRecord(
            node_id=node_id,
            tenant_id=tenant_id,
            hostname=row.hostname,
            platform=PlatformType(row.platform),
            agent_version=row.agent_version,
            posture_status=_normalize_posture_status(row.posture_status),
            approval_gate=row.approval_gate,
            notes=row.notes,
            last_seen_at=row.last_seen_at,
        )

    async def list_nodes_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        platform: PlatformType | None = None,
    ) -> list[FleetNodeRecord]:
        """List registered fleet nodes for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(FleetNodeORM).where(FleetNodeORM.tenant_id == tenant_id)
        if platform is not None:
            stmt = stmt.where(FleetNodeORM.platform == platform.value)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            FleetNodeRecord(
                node_id=r.node_id,
                tenant_id=r.tenant_id,
                hostname=r.hostname,
                platform=PlatformType((r.platform or "other").lower()),
                agent_version=r.agent_version,
                posture_status=_normalize_posture_status(r.posture_status),
                approval_gate=r.approval_gate,
                notes=r.notes,
                last_seen_at=r.last_seen_at,
            )
            for r in rows
        ]

    async def get_node_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        node_id: str,
    ) -> FleetNodeRecord | None:
        """Retrieve a single fleet node if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(FleetNodeORM).where(
            FleetNodeORM.tenant_id == tenant_id,
            FleetNodeORM.node_id == node_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return FleetNodeRecord(
            node_id=r.node_id,
            tenant_id=r.tenant_id,
            hostname=r.hostname,
            platform=PlatformType(r.platform),
            agent_version=r.agent_version,
            posture_status=_normalize_posture_status(r.posture_status),
            approval_gate=r.approval_gate,
            notes=r.notes,
            last_seen_at=r.last_seen_at,
        )

    async def get_summary_db(
        self,
        db: AsyncSession,
        tenant_id: str,
    ) -> FleetSummary:
        """Compute tenant-scoped fleet posture summary."""
        await set_rls_tenant(db, tenant_id)
        nodes = await self.list_nodes_db(db, tenant_id)
        by_platform: dict[str, int] = {}
        by_posture: dict[str, int] = {}
        for n in nodes:
            by_platform[n.platform.value] = by_platform.get(n.platform.value, 0) + 1
            by_posture[n.posture_status] = by_posture.get(n.posture_status, 0) + 1
        return FleetSummary(
            tenant_id=tenant_id,
            total_nodes=len(nodes),
            by_platform=by_platform,
            by_posture=by_posture,
        )


fleet_service = FleetService()
