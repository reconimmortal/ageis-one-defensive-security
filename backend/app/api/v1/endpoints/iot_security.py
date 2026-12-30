"""AEGIS ONE — DOM-J IoT / OT / ICS Security Endpoints.

Tenant-scoped, RBAC-protected passive IoT/OT/ICS inventory snapshot analysis API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.iot_security_service import (
    IotSecurityAssessmentReport,
    IotSecurityAssessmentRequest,
    PersistedIotFinding,
    Severity,
    iot_security_service,
)

router = APIRouter()


class IotSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=IotSecurityHealthResponse,
    summary="DOM-J IoT/OT/ICS Security module health",
)
async def get_iot_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> IotSecurityHealthResponse:
    """Return health and passive operational mode for DOM-J."""
    tenant_id = require_tenant_id(current_user)
    return IotSecurityHealthResponse(
        status="healthy",
        domain="DOM-J",
        mode="passive_inventory_snapshot_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=IotSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive IoT/OT/ICS inventory snapshot assessment",
)
async def run_iot_security_assessment(
    payload: IotSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> IotSecurityAssessmentReport:
    """Execute a passive DOM-J assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await iot_security_service.run_assessment_db(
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
    "/findings",
    response_model=list[PersistedIotFinding],
    summary="List DOM-J findings for the current tenant",
)
async def list_iot_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedIotFinding]:
    """List IoT/OT/ICS security findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await iot_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedIotFinding,
    summary="Get a single DOM-J finding",
)
async def get_iot_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedIotFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await iot_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
