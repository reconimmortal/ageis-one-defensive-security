"""AEGIS ONE — DOM-M Compliance, Audit & Continuous Governance Endpoints.

Tenant-scoped, RBAC-protected passive control-mapping & evidence API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.compliance_service import (
    ComplianceAssessmentReport,
    ComplianceAssessmentRequest,
    PersistedComplianceControl,
    Severity,
    compliance_service,
)

router = APIRouter()


class ComplianceHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=ComplianceHealthResponse,
    summary="DOM-M Compliance & Governance module health",
)
async def get_compliance_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> ComplianceHealthResponse:
    """Return health and passive operational mode for DOM-M."""
    tenant_id = require_tenant_id(current_user)
    return ComplianceHealthResponse(
        status="healthy",
        domain="DOM-M",
        mode="control_mapping_only_not_legal_attestation",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=ComplianceAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive compliance control-mapping assessment",
)
async def run_compliance_assessment(
    payload: ComplianceAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> ComplianceAssessmentReport:
    """Execute a passive DOM-M control-mapping assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await compliance_service.run_assessment_db(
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
    "/controls",
    response_model=list[PersistedComplianceControl],
    summary="List DOM-M control evaluations for the current tenant",
)
async def list_compliance_controls(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedComplianceControl]:
    """List compliance control evaluations scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await compliance_service.list_controls_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/controls/{finding_id}",
    response_model=PersistedComplianceControl,
    summary="Get a single DOM-M control evaluation",
)
async def get_compliance_control(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedComplianceControl:
    """Retrieve a specific control evaluation owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    control = await compliance_service.get_control_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if control is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Control '{finding_id}' not found.",
        )
    return control
