"""AEGIS ONE — DOM-G Email, Browser & Human Security Endpoints.

Tenant-scoped, RBAC-protected passive phishing & email metadata analysis API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.email_security_service import (
    EmailSecurityAssessmentReport,
    EmailSecurityAssessmentRequest,
    PersistedEmailFinding,
    Severity,
    email_security_service,
)

router = APIRouter()


class EmailSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=EmailSecurityHealthResponse,
    summary="DOM-G Email Security module health",
)
async def get_email_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> EmailSecurityHealthResponse:
    """Return health and passive operational mode for DOM-G."""
    tenant_id = require_tenant_id(current_user)
    return EmailSecurityHealthResponse(
        status="healthy",
        domain="DOM-G",
        mode="passive_metadata_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=EmailSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive email & phishing metadata assessment",
)
async def run_email_security_assessment(
    payload: EmailSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> EmailSecurityAssessmentReport:
    """Execute a passive DOM-G assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await email_security_service.run_assessment_db(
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
    response_model=list[PersistedEmailFinding],
    summary="List DOM-G findings for the current tenant",
)
async def list_email_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedEmailFinding]:
    """List email security findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await email_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedEmailFinding,
    summary="Get a single DOM-G finding",
)
async def get_email_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedEmailFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await email_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
