"""Unit tests for Role-Based Access Control (RBAC) & Least-Privilege Rules."""

from backend.app.core.rbac import (
    PermissionCode,
    RoleName,
    get_permissions_for_roles,
)


def test_platform_owner_has_all_permissions():
    """Verify Platform Owner role holds comprehensive administrative permissions."""
    perms = get_permissions_for_roles([RoleName.PLATFORM_OWNER])
    assert PermissionCode.USERS_MANAGE in perms
    assert PermissionCode.POLICIES_MANAGE in perms
    assert PermissionCode.REMEDIATION_AUTHORIZE in perms
    assert PermissionCode.AUDIT_READ in perms


def test_security_analyst_least_privilege_boundary():
    """Verify Security Analyst cannot manage users or author policies (privilege escalation defense)."""
    perms = get_permissions_for_roles([RoleName.SECURITY_ANALYST])
    assert PermissionCode.ALERTS_READ in perms
    assert PermissionCode.ALERTS_TRIAGE in perms
    assert PermissionCode.AUDIT_READ in perms
    # Denied by default
    assert PermissionCode.USERS_MANAGE not in perms
    assert PermissionCode.POLICIES_MANAGE not in perms
    assert PermissionCode.REMEDIATION_AUTHORIZE not in perms


def test_security_operator_least_privilege_boundary():
    """Verify Security Operator has remediation authority but cannot manage users."""
    perms = get_permissions_for_roles([RoleName.SECURITY_OPERATOR])
    assert PermissionCode.REMEDIATION_AUTHORIZE in perms
    assert PermissionCode.ALERTS_READ in perms
    assert PermissionCode.USERS_MANAGE not in perms
    assert PermissionCode.POLICIES_MANAGE not in perms


def test_auditor_has_strictly_read_only_permissions():
    """Verify Auditor role possesses zero write or remediation permissions."""
    perms = get_permissions_for_roles([RoleName.AUDITOR])
    assert PermissionCode.AUDIT_READ in perms
    assert PermissionCode.POLICIES_READ in perms
    assert PermissionCode.USERS_MANAGE not in perms
    assert PermissionCode.REMEDIATION_AUTHORIZE not in perms
    assert PermissionCode.POLICIES_MANAGE not in perms


def test_read_only_viewer_minimal_access():
    """Verify Read-Only Viewer is restricted to minimal observation permissions."""
    perms = get_permissions_for_roles([RoleName.READ_ONLY_VIEWER])
    assert PermissionCode.ASSETS_READ in perms
    assert PermissionCode.ALERTS_READ in perms
    assert len(perms) == 2


def test_unknown_role_denies_all_permissions():
    """Verify unknown or unassigned roles receive zero permissions (deny by default)."""
    perms = get_permissions_for_roles(["UnknownMaliciousRole"])
    assert len(perms) == 0
