"""AEGIS ONE — DOM-K Zero Trust Architecture Endpoints.

Tenant-scoped, RBAC-protected advisory zero-trust posture evaluation API.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import get_db
from backend.app.services.zero_trust_service import (
    PersistedZtaFinding,
    Severity,
    ZeroTrustEvaluationReport,
    ZeroTrustEvaluationRequest,
    zero_trust_service,
)

router = APIRouter()


class ZeroTrustHealthResponse(BaseModel):
    status: str
    domain: str
    mode: str
    tenant_id: str


@router.get(
    "/health",
    response_model=ZeroTrustHealthResponse,
    summary="DOM-K Zero Trust module health",
)
async def get_zero_trust_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> ZeroTrustHealthResponse:
    """Return health and advisory operational mode for DOM-K."""
    tenant_id = require_tenant_id(current_user)
    return ZeroTrustHealthResponse(
        status="healthy",
        domain="DOM-K",
        mode="advisory_only",
        tenant_id=tenant_id,
    )


@router.post(
    "/evaluations",
    response_model=ZeroTrustEvaluationReport,
    status_code=status.HTTP_201_CREATED,
    summary="Run advisory zero-trust posture evaluation",
)
async def run_zero_trust_evaluation(
    payload: ZeroTrustEvaluationRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> ZeroTrustEvaluationReport:
    """Execute an advisory DOM-K evaluation scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    try:
        return await zero_trust_service.evaluate_db(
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
    response_model=list[PersistedZtaFinding],
    summary="List DOM-K findings for the current tenant",
)
async def list_zero_trust_findings(
    severity: Severity | None = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> list[PersistedZtaFinding]:
    """List zero-trust findings scoped to the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    return await zero_trust_service.list_findings_db(db, tenant_id=tenant_id, severity=severity)


@router.get(
    "/findings/{finding_id}",
    response_model=PersistedZtaFinding,
    summary="Get a single DOM-K finding",
)
async def get_zero_trust_finding(
    finding_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
    db: AsyncSession = Depends(get_db),
) -> PersistedZtaFinding:
    """Retrieve a specific finding owned by the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    finding = await zero_trust_service.get_finding_db(db, tenant_id=tenant_id, finding_id=finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    return finding
