"""AEGIS ONE — DOM-D API Security Posture Endpoints.

Read-only inspection of locally registered API route security posture.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.services.api_security_posture_service import (
    APISecurityPostureReport,
    analyze_api_posture,
)
from backend.app.services.sca_posture_service import (
    SCAPostureReport,
    analyze_requirements_posture,
)

router = APIRouter()


@router.get(
    "/posture",
    response_model=APISecurityPostureReport,
    summary="Inspect local API security posture",
)
async def get_api_security_posture(
    request: Request,
    path_prefix: str | None = Query(
        default=None,
        max_length=128,
        description="Optional route path prefix filter (must start with '/').",
    ),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> APISecurityPostureReport:
    """Return an objective security posture report for locally registered API routes."""
    tenant_id = require_tenant_id(current_user)
    try:
        return analyze_api_posture(
            routes=request.app.routes,
            tenant_id=tenant_id,
            path_prefix=path_prefix,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.get(
    "/sca-posture",
    response_model=SCAPostureReport,
    summary="Inspect local Python dependency manifest posture",
)
async def get_sca_posture(
    manifest: str = Query(
        default="requirements.lock.txt",
        pattern="^(requirements\\.txt|requirements\\.lock\\.txt)$",
        description="Local manifest file to inspect.",
    ),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> SCAPostureReport:
    """Return local SCA dependency pinning/hygiene posture."""
    tenant_id = require_tenant_id(current_user)
    try:
        return analyze_requirements_posture(Path(manifest), tenant_id=tenant_id)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

