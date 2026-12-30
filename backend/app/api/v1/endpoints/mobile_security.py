"""AEGIS ONE — DOM-L Mobile Security Sensors Endpoints.

Tenant-scoped, RBAC-protected passive mobile device posture snapshot API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.mobile_security_service import (
    MobileSecurityAssessmentReport,
    MobileSecurityAssessmentRequest,
    PersistedMobileFinding,
    Severity,
    mobile_security_service,
)

router = APIRouter()


class MobileSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=MobileSecurityHealthResponse,
    summary="DOM-L Mobile Security module health",
)
async def get_mobile_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> MobileSecurityHealthResponse:
    """Return health and passive operational mode for DOM-L."""
    tenant_id = require_tenant_id(current_user)
    return MobileSecurityHealthResponse(
        status="healthy",
        domain="DOM-L",
        mode="passive_snapshot_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=MobileSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive mobile device posture snapshot assessment",
)
async def run_mobile_security_assessment(
    payload: MobileSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> MobileSecurityAssessmentReport:
    """Execute a passive DOM-L assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await mobile_security_service.run_assessment_db(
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
    response_model=list[PersistedMobileFinding],
    summary="List DOM-L findings for the current tenant",
)
async def list_mobile_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedMobileFinding]:
    """List mobile security findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await mobile_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedMobileFinding,
    summary="Get a single DOM-L finding",
)
async def get_mobile_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedMobileFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await mobile_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
