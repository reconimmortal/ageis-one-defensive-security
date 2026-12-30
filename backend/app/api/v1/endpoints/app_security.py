"""AEGIS ONE — DOM-D Application & Web Security Endpoints.

Tenant-scoped, RBAC-protected passive application security assessment API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.app_security_service import (
    AppSecurityAssessmentReport,
    AppSecurityAssessmentRequest,
    AppSecurityFinding,
    RemediationGuidance,
    Severity,
    app_security_service,
)

router = APIRouter()


class AppSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=AppSecurityHealthResponse,
    summary="DOM-D Application Security module health",
)
async def get_app_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> AppSecurityHealthResponse:
    """Return health and passive operational mode for DOM-D."""
    tenant_id = require_tenant_id(current_user)
    return AppSecurityHealthResponse(
        status="healthy",
        domain="DOM-D",
        mode="passive_read_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=AppSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive application security assessment",
)
async def run_app_security_assessment(
    request: Request,
    payload: AppSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> AppSecurityAssessmentReport:
    """Execute a passive DOM-D assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await app_security_service.run_assessment_db(
            db,
            tenant_id=tenant_id,
            routes=request.app.routes,
            request_data=payload,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.get(
    "/findings",
    response_model=list[AppSecurityFinding],
    summary="List DOM-D findings for the current tenant",
)
async def list_app_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[AppSecurityFinding]:
    """List application security findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await app_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=AppSecurityFinding,
    summary="Get a single DOM-D finding",
)
async def get_app_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> AppSecurityFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await app_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding


@router.get(
    "/remediations",
    response_model=list[RemediationGuidance],
    summary="List remediation recommendations for the current tenant",
)
async def list_app_security_remediations(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[RemediationGuidance]:
    """Return remediation recommendations for findings owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await app_security_service.get_remediations_db(db, tenant_id=tenant_id)
