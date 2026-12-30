"""AEGIS ONE — DOM-I AI Security Endpoints.

Tenant-scoped, RBAC-protected passive AI/ML prompt & output safety analysis API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.ai_security_service import (
    AiSecurityAssessmentReport,
    AiSecurityAssessmentRequest,
    PersistedAiFinding,
    Severity,
    ai_security_service,
)

router = APIRouter()


class AiSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=AiSecurityHealthResponse,
    summary="DOM-I AI Security module health",
)
async def get_ai_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> AiSecurityHealthResponse:
    """Return health and passive operational mode for DOM-I."""
    tenant_id = require_tenant_id(current_user)
    return AiSecurityHealthResponse(
        status="healthy",
        domain="DOM-I",
        mode="passive_sample_analysis",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=AiSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive AI security sample assessment",
)
async def run_ai_security_assessment(
    payload: AiSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> AiSecurityAssessmentReport:
    """Execute a passive DOM-I assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await ai_security_service.run_assessment_db(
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
    response_model=list[PersistedAiFinding],
    summary="List DOM-I findings for the current tenant",
)
async def list_ai_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedAiFinding]:
    """List AI security findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await ai_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedAiFinding,
    summary="Get a single DOM-I finding",
)
async def get_ai_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedAiFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await ai_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
