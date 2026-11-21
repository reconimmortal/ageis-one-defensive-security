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
    },
    RoleName.SECURITY_ANALYST: {
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
        PermissionCode.ALERTS_TRIAGE,
        PermissionCode.AUDIT_READ,
        PermissionCode.REPORTS_EXPORT,
        PermissionCode.POLICIES_READ,
    },
    RoleName.SECURITY_OPERATOR: {
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
        PermissionCode.REMEDIATION_AUTHORIZE,
        PermissionCode.POLICIES_READ,
    },
    RoleName.AUDITOR: {
        PermissionCode.AUDIT_READ,
        PermissionCode.POLICIES_READ,
        PermissionCode.ASSETS_READ,
        PermissionCode.REPORTS_EXPORT,
    },
    RoleName.READ_ONLY_VIEWER: {
        PermissionCode.ASSETS_READ,
        PermissionCode.ALERTS_READ,
    },
}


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
