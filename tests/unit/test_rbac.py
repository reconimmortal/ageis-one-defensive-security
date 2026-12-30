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


def test_require_tenant_id_valid_and_missing():
    """Verify require_tenant_id returns non-empty tenant_id and rejects blank/missing values with 403."""
    import pytest
    from fastapi import HTTPException

    from backend.app.core.rbac import require_tenant_id
    from backend.app.core.security import TokenPayload

    valid = TokenPayload(
        sub="u1",
        tenant_id="  org-alpha  ",
        email="u1@example.com",
        roles=[RoleName.SECURITY_ANALYST],
        exp=9999999999,
        iat=1000000000,
    )
    assert require_tenant_id(valid) == "org-alpha"

    blank = TokenPayload(
        sub="u2",
        tenant_id="   ",
        email="u2@example.com",
        roles=[RoleName.SECURITY_ANALYST],
        exp=9999999999,
        iat=1000000000,
    )
    with pytest.raises(HTTPException) as exc_info:
        require_tenant_id(blank)
    assert exc_info.value.status_code == 403
