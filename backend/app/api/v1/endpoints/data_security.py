"""AEGIS ONE — DOM-F Data Security & Privacy Endpoints.

Tenant-scoped, RBAC-protected passive DLP & PII classification API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.data_security_service import (
    DataSecurityAssessmentReport,
    DataSecurityAssessmentRequest,
    PersistedDataFinding,
    Severity,
    data_security_service,
)

router = APIRouter()


class DataSecurityHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=DataSecurityHealthResponse,
    summary="DOM-F Data Security module health",
)
async def get_data_security_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> DataSecurityHealthResponse:
    """Return health and passive operational mode for DOM-F."""
    tenant_id = require_tenant_id(current_user)
    return DataSecurityHealthResponse(
        status="healthy",
        domain="DOM-F",
        mode="passive_read_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/assessments",
    response_model=DataSecurityAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run passive DLP & PII classification assessment",
)
async def run_data_security_assessment(
    payload: DataSecurityAssessmentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> DataSecurityAssessmentReport:
    """Execute a passive DOM-F assessment scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await data_security_service.run_assessment_db(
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
    response_model=list[PersistedDataFinding],
    summary="List DOM-F findings for the current tenant",
)
async def list_data_security_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedDataFinding]:
    """List data security findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await data_security_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedDataFinding,
    summary="Get a single DOM-F finding",
)
async def get_data_security_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedDataFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await data_security_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
