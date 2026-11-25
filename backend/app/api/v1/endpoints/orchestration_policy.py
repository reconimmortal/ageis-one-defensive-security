"""
AEGIS ONE — Phase 9 Orchestration Policy API Endpoints
Manages per-tenant orchestration policies including emergency halt.
"""
from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import TenantOrchestrationPolicy
from backend.app.services.orchestration_policy_service import orchestration_policy_service

router = APIRouter(prefix="/orchestration/policy", tags=["Orchestration Policy"])


def _tenant_id(user: TokenPayload) -> str:
    return getattr(user, "organization_id", None) or getattr(user, "tenant_id", "default-tenant")


@router.get("", response_model=TenantOrchestrationPolicy)
async def get_policy(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> TenantOrchestrationPolicy:
    """Return the current orchestration policy for the authenticated tenant."""
    return await orchestration_policy_service.get_policy(_tenant_id(user))


@router.put("", response_model=TenantOrchestrationPolicy)
async def update_policy(
    policy: TenantOrchestrationPolicy,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> TenantOrchestrationPolicy:
    """Update the orchestration policy for the authenticated tenant."""
    tenant_id = _tenant_id(user)
    if policy.tenant_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Policy tenant_id does not match authenticated tenant.",
        )
    actor = getattr(user, "email", getattr(user, "sub", "unknown"))
    return await orchestration_policy_service.update_policy(tenant_id, policy, actor)


@router.post("/emergency-halt", response_model=TenantOrchestrationPolicy)
async def emergency_halt(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> TenantOrchestrationPolicy:
    """Immediately halt all orchestration for the authenticated tenant."""
    actor = getattr(user, "email", getattr(user, "sub", "unknown"))
    return await orchestration_policy_service.emergency_halt(_tenant_id(user), actor)


@router.post("/clear-halt", response_model=TenantOrchestrationPolicy)
async def clear_halt(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> TenantOrchestrationPolicy:
    """Clear an emergency halt for the authenticated tenant (requires explicit operator action)."""
    actor = getattr(user, "email", getattr(user, "sub", "unknown"))
    return await orchestration_policy_service.clear_halt(_tenant_id(user), actor)
