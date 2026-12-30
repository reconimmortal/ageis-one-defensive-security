"""AEGIS ONE — DOM-E Cloud & Infrastructure Security Endpoints.

Tenant-scoped, RBAC-protected passive CSPM snapshot analysis API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.cloud_security_service import (
    CloudSecurityAssessmentReport,
    CloudSecurityAssessmentRequest,
    PersistedCloudFinding,
    Severity,
    cloud_security_service,
)

router = APIRouter()


class CloudSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=CloudSecurityHealthResponse,
    summary="DOM-E Cloud Security module health",
)
async def get_cloud_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> CloudSecurityHealthResponse:
    """Return health and passive operational mode for DOM-E."""
    tenant_id = require_tenant_id(current_user)
    return CloudSecurityHealthResponse(
        status="healthy",
        domain="DOM-E",
        mode="passive_snapshot_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=CloudSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive CSPM configuration snapshot assessment",
)
async def run_cloud_security_assessment(
    payload: CloudSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> CloudSecurityAssessmentReport:
    """Execute a passive DOM-E assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await cloud_security_service.run_assessment_db(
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
    response_model=list[PersistedCloudFinding],
    summary="List DOM-E findings for the current tenant",
)
async def list_cloud_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedCloudFinding]:
    """List cloud posture findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await cloud_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedCloudFinding,
    summary="Get a single DOM-E finding",
)
async def get_cloud_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedCloudFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await cloud_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
