"""AEGIS ONE — DOM-N Enterprise & Fleet Management Endpoints.

Tenant-scoped, RBAC-protected central-plane fleet inventory API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.fleet_service import (
    FleetNodeRecord,
    FleetNodeRegisterRequest,
    FleetSummary,
    PlatformType,
    fleet_service,
)

router = APIRouter()


class FleetHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=FleetHealthResponse,
    summary="DOM-N Fleet Management module health",
)
async def get_fleet_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> FleetHealthResponse:
    """Return health and advisory operational mode for DOM-N."""
    tenant_id = require_tenant_id(current_user)
    return FleetHealthResponse(
        status="healthy",
        domain="DOM-N",
        mode="advisory_inventory_human_approval_required",
        tenant_id=tenant_id,
    )


@router.post(
    "/nodes",
    response_model=FleetNodeRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Register a fleet node inventory snapshot",
)
async def register_fleet_node(
    payload: FleetNodeRegisterRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> FleetNodeRecord:
    """Register a fleet node scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await fleet_service.register_node_db(
            db,
            tenant_id=tenant_id,
            request_data=payload,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.get(
    "/nodes",
    response_model=list[FleetNodeRecord],
    summary="List DOM-N fleet nodes for the current tenant",
)
async def list_fleet_nodes(
    platform: PlatformType | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[FleetNodeRecord]:
    """List fleet nodes scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await fleet_service.list_nodes_db(db, tenant_id=tenant_id, platform=platform)


@router.get(
    "/nodes/{node_id}",
    response_model=FleetNodeRecord,
    summary="Get a single DOM-N fleet node",
)
async def get_fleet_node(
    node_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> FleetNodeRecord:
    """Retrieve a specific fleet node owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    node = await fleet_service.get_node_db(db, tenant_id=tenant_id, node_id=node_id)
    if node is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Node '{node_id}' not found.",
        )
    return node


@router.get(
    "/summary",
    response_model=FleetSummary,
    summary="Get tenant-scoped fleet posture summary",
)
async def get_fleet_summary(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> FleetSummary:
    """Return fleet posture summary scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await fleet_service.get_summary_db(db, tenant_id=tenant_id)
