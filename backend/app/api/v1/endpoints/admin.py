"""AEGIS ONE — Protected Administrative & Audit Endpoints.

Enforces least-privilege RBAC permission boundaries on high-security operations.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.audit.service import AuditEntry, audit_service
from backend.app.core.rbac import PermissionCode, RoleName, require_permission, require_role
from backend.app.core.security import TokenPayload
from backend.app.services.iam_service import iam_service

router = APIRouter()


class AuditLogResponse(BaseModel):
    total_entries: int
    entries: List[AuditEntry]


class ChainVerificationResponse(BaseModel):
    is_valid: bool
    message: str
    verified_count: int


class PolicyCreateRequest(BaseModel):
    name: str
    description: str
    rules: Dict[str, Any]


class PolicyCreateResponse(BaseModel):
    status: str
    policy_id: str
    name: str


@router.get(
    "/audit-logs",
    response_model=AuditLogResponse,
    summary="Retrieve Tamper-Evident Audit Ledger",
    tags=["Administration & Audit"],
)
async def get_audit_logs(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.AUDIT_READ)),
) -> AuditLogResponse:
    """Retrieve audit ledger entries scoped to the authenticated caller's tenant."""
    # Enforce tenant isolation: Platform Owner can view all or tenant-filtered; other roles strictly tenant-scoped
    tenant_filter = current_user.tenant_id if current_user.tenant_id != "system" else None
    entries = audit_service.get_entries(organization_id=tenant_filter)
    return AuditLogResponse(total_entries=len(entries), entries=entries)


@router.get(
    "/audit-logs/verify-chain",
    response_model=ChainVerificationResponse,
    summary="Verify HMAC Audit Chain Cryptographic Integrity",
    tags=["Administration & Audit"],
)
async def verify_audit_chain(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.AUDIT_READ)),
) -> ChainVerificationResponse:
    """Verify cryptographic HMAC SHA-256 chain. Detects unauthorized insertion, modification, or deletion."""
    tenant_filter = current_user.tenant_id if current_user.tenant_id != "system" else None
    is_valid, msg, count = audit_service.verify_chain_integrity(organization_id=tenant_filter)
    return ChainVerificationResponse(
        is_valid=is_valid,
        message=msg,
        verified_count=count,
    )


@router.post(
    "/policies",
    response_model=PolicyCreateResponse,
    summary="Create Security Policy",
    tags=["Administration & Audit"],
)
async def create_security_policy(
    payload: PolicyCreateRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> PolicyCreateResponse:
    """Define a security policy. Restricted strictly to roles with 'policies:manage' permission."""
    policy_id = f"pol-{payload.name.lower().replace(' ', '-')}"
    audit_service.record_event(
        organization_id=current_user.tenant_id,
        actor_email=current_user.email,
        action="POLICY_CREATED",
        entity_type="POLICY",
        entity_id=policy_id,
        outcome="SUCCESS",
        context={"policy_name": payload.name},
    )
    return PolicyCreateResponse(
        status="created",
        policy_id=policy_id,
        name=payload.name,
    )


class TenantCreateRequest(BaseModel):
    tenant_id: str = Field(..., min_length=2, max_length=128)
    display_name: str = Field(..., min_length=2, max_length=256)
    plan_tier: str = Field(default="standard", max_length=32)
    max_sessions_per_user: Optional[int] = Field(default=None, ge=1)


class TenantStatusUpdateRequest(BaseModel):
    status: str = Field(..., description="ACTIVE | SUSPENDED | DELETED")


class TenantResponse(BaseModel):
    tenant_id: str
    display_name: str
    status: str
    plan_tier: str
    max_sessions_per_user: Optional[int] = None


@router.post(
    "/tenants",
    response_model=TenantResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Tenant in Authoritative Registry",
    tags=["Administration & Audit"],
)
async def create_tenant_route(
    payload: TenantCreateRequest,
    current_user: TokenPayload = Depends(require_role(RoleName.PLATFORM_OWNER)),
) -> TenantResponse:
    """Register a new tenant (Platform Owner only)."""
    ok, msg, tenant = await iam_service.create_tenant(
        tenant_id=payload.tenant_id,
        display_name=payload.display_name,
        plan_tier=payload.plan_tier,
        max_sessions_per_user=payload.max_sessions_per_user,
        created_by=current_user.email,
    )
    if not ok or tenant is None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=msg)
    return TenantResponse(
        tenant_id=tenant.id,
        display_name=tenant.display_name,
        status=tenant.status,
        plan_tier=tenant.plan_tier,
        max_sessions_per_user=tenant.max_sessions_per_user,
    )


@router.patch(
    "/tenants/{tenant_id}/status",
    response_model=TenantResponse,
    summary="Update Tenant Lifecycle Status",
    tags=["Administration & Audit"],
)
async def update_tenant_status_route(
    tenant_id: str,
    payload: TenantStatusUpdateRequest,
    current_user: TokenPayload = Depends(require_role(RoleName.PLATFORM_OWNER)),
) -> TenantResponse:
    """Activate, suspend, or soft-delete a tenant (Platform Owner only)."""
    ok, msg, tenant = await iam_service.update_tenant_status(
        tenant_id=tenant_id,
        new_status=payload.status,
        actor_email=current_user.email,
    )
    if not ok or tenant is None:
        code = status.HTTP_404_NOT_FOUND if "not found" in msg.lower() else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=msg)
    return TenantResponse(
        tenant_id=tenant.id,
        display_name=tenant.display_name,
        status=tenant.status,
        plan_tier=tenant.plan_tier,
        max_sessions_per_user=tenant.max_sessions_per_user,
    )
