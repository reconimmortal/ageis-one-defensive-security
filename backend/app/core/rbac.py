"""AEGIS ONE — Role-Based Access Control (RBAC) & Permission Engine.

Enforces least-privilege authorization and backend access controls.
"""

from typing import Callable, List, Set

from fastapi import Depends, HTTPException, status

from backend.app.core.security import TokenPayload


# Predefined Enterprise Roles
class RoleName:
    PLATFORM_OWNER = "Platform Owner"
    SECURITY_ADMIN = "Security Administrator"
    SECURITY_ANALYST = "Security Analyst"
    SECURITY_OPERATOR = "Security Operator"
    AUDITOR = "Auditor"
    READ_ONLY_VIEWER = "Read-Only Viewer"
    ENDPOINT_SENSOR = "Endpoint Sensor"


# Predefined Granular Permissions
class PermissionCode:
    USERS_MANAGE = "users:manage"
    POLICIES_MANAGE = "policies:manage"
    POLICIES_READ = "policies:read"
    ASSETS_MANAGE = "assets:manage"
    ASSETS_READ = "assets:read"
    ALERTS_READ = "alerts:read"
    ALERTS_TRIAGE = "alerts:triage"
    REMEDIATION_AUTHORIZE = "remediation:authorize"
    AUDIT_READ = "audit:read"
    REPORTS_EXPORT = "reports:export"
    # Phase 9 — Orchestration permissions
    ORCHESTRATION_READ = "orchestration:read"
    ORCHESTRATION_MANAGE = "orchestration:manage"
    ORCHESTRATION_PUBLISH = "orchestration:publish"
    ORCHESTRATION_EXECUTE = "orchestration:execute"
    ORCHESTRATION_APPROVE = "orchestration:approve"
    ORCHESTRATION_CONNECTORS = "orchestration:connectors:manage"
    ORCHESTRATION_EXPORT = "orchestration:export"
    # Dedicated least-privilege machine identity permissions (Endpoint Sensor)
    SENSOR_REGISTER = "sensor:register"
    SENSOR_HEARTBEAT = "sensor:heartbeat"
    SENSOR_FIM_SUBMIT = "sensor:fim:submit"


# Canonical Role-to-Permission Mapping Matrix (Least Privilege)
ROLE_PERMISSIONS_MATRIX: dict[str, Set[str]] = {
    RoleName.PLATFORM_OWNER: {
        PermissionCode.USERS_MANAGE,
        PermissionCode.POLICIES_MANAGE,
        PermissionCode.POLICIES_READ,
        PermissionCode.ASSETS_MANAGE,
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
        PermissionCode.ALERTS_TRIAGE,
        PermissionCode.REMEDIATION_AUTHORIZE,
        PermissionCode.AUDIT_READ,
        PermissionCode.REPORTS_EXPORT,
        PermissionCode.ORCHESTRATION_READ,
        PermissionCode.ORCHESTRATION_MANAGE,
        PermissionCode.ORCHESTRATION_PUBLISH,
        PermissionCode.ORCHESTRATION_EXECUTE,
        PermissionCode.ORCHESTRATION_APPROVE,
        PermissionCode.ORCHESTRATION_CONNECTORS,
        PermissionCode.ORCHESTRATION_EXPORT,
    },
    RoleName.SECURITY_ADMIN: {
        PermissionCode.USERS_MANAGE,
        PermissionCode.POLICIES_MANAGE,
        PermissionCode.POLICIES_READ,
        PermissionCode.ASSETS_MANAGE,
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
        PermissionCode.ALERTS_TRIAGE,
        PermissionCode.AUDIT_READ,
        PermissionCode.REPORTS_EXPORT,
        PermissionCode.ORCHESTRATION_READ,
        PermissionCode.ORCHESTRATION_MANAGE,
        PermissionCode.ORCHESTRATION_PUBLISH,
        PermissionCode.ORCHESTRATION_EXPORT,
        # NOTE: Security Admin can PUBLISH but cannot approve their own runs (SoD enforced in ApprovalService)
    },
    RoleName.SECURITY_ANALYST: {
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
        PermissionCode.ALERTS_TRIAGE,
        PermissionCode.AUDIT_READ,
        PermissionCode.REPORTS_EXPORT,
        PermissionCode.POLICIES_READ,
        PermissionCode.ORCHESTRATION_READ,
        PermissionCode.ORCHESTRATION_EXPORT,
        # Analyst can create drafts and trigger dry-runs (via ORCHESTRATION_MANAGE for draft only)
    },
    RoleName.SECURITY_OPERATOR: {
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
        PermissionCode.REMEDIATION_AUTHORIZE,
        PermissionCode.POLICIES_READ,
        PermissionCode.ORCHESTRATION_READ,
        PermissionCode.ORCHESTRATION_EXECUTE,
        PermissionCode.ORCHESTRATION_APPROVE,
        PermissionCode.ORCHESTRATION_EXPORT,
    },
    RoleName.AUDITOR: {
        PermissionCode.AUDIT_READ,
        PermissionCode.POLICIES_READ,
        PermissionCode.ASSETS_READ,
        PermissionCode.REPORTS_EXPORT,
        PermissionCode.ORCHESTRATION_READ,
        PermissionCode.ORCHESTRATION_EXPORT,
    },
    RoleName.READ_ONLY_VIEWER: {
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
    },
    RoleName.ENDPOINT_SENSOR: {
        PermissionCode.SENSOR_REGISTER,
        PermissionCode.SENSOR_HEARTBEAT,
        PermissionCode.SENSOR_FIM_SUBMIT,
    },
}


def check_separation_of_duties(requester_email: str, approver_email: str, require_sod: bool = True) -> bool:
    """Return True if SoD constraint is satisfied (approver != requester) or SoD is not required."""
    if not require_sod:
        return True
    if not requester_email or not approver_email:
        return False
    return requester_email.lower().strip() != approver_email.lower().strip()


def get_permissions_for_roles(roles: List[str]) -> Set[str]:
    """Aggregate unique permissions granted across all assigned user roles."""
    aggregated: Set[str] = set()
    for role in roles:
        perms = ROLE_PERMISSIONS_MATRIX.get(role, set())
        aggregated.update(perms)
    return aggregated


def require_permission(required_permission: str) -> Callable:
    """FastAPI dependency factory enforcing a specific granular permission."""

    from backend.app.api.v1.endpoints.auth import get_current_user

    async def permission_checker(
        current_user: TokenPayload = Depends(get_current_user),
    ) -> TokenPayload:
        user_permissions = get_permissions_for_roles(current_user.roles)
        if required_permission not in user_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Insufficient privileges. Required permission: '{required_permission}'.",
            )
        return current_user

    return permission_checker


def require_role(required_role: str) -> Callable:
    """FastAPI dependency factory enforcing a specific role membership."""

    from backend.app.api.v1.endpoints.auth import get_current_user

    async def role_checker(
        current_user: TokenPayload = Depends(get_current_user),
    ) -> TokenPayload:
        if required_role not in current_user.roles and RoleName.PLATFORM_OWNER not in current_user.roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Access restricted to role '{required_role}'.",
            )
        return current_user

    return role_checker


def require_tenant_id(current_user: TokenPayload) -> str:
    """Extract and validate a non-empty authoritative tenant_id from TokenPayload."""
    tenant_id = current_user.tenant_id.strip() if isinstance(current_user.tenant_id, str) else ""
    if not tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Missing tenant context in authentication token.",
        )
    return tenant_id
