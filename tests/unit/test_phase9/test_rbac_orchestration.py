"""Unit tests for Phase 9 RBAC permissions and Separation of Duties."""
from backend.app.core.rbac import (
    PermissionCode,
    RoleName,
    check_separation_of_duties,
    get_permissions_for_roles,
)


def test_rbac_orchestration_matrix():
    analyst = get_permissions_for_roles([RoleName.SECURITY_ANALYST])
    assert PermissionCode.ORCHESTRATION_READ in analyst
    assert PermissionCode.ORCHESTRATION_APPROVE not in analyst
    assert PermissionCode.ORCHESTRATION_PUBLISH not in analyst
    assert PermissionCode.ORCHESTRATION_EXECUTE not in analyst

    operator = get_permissions_for_roles([RoleName.SECURITY_OPERATOR])
    assert PermissionCode.ORCHESTRATION_APPROVE in operator
    assert PermissionCode.ORCHESTRATION_EXECUTE in operator
    assert PermissionCode.ORCHESTRATION_PUBLISH not in operator

    admin = get_permissions_for_roles([RoleName.SECURITY_ADMIN])
    assert PermissionCode.ORCHESTRATION_PUBLISH in admin
    assert PermissionCode.ORCHESTRATION_MANAGE in admin
    assert PermissionCode.ORCHESTRATION_APPROVE not in admin


def test_separation_of_duties_helper():
    assert check_separation_of_duties("alice@aegis.local", "bob@aegis.local", True) is True
    assert check_separation_of_duties("alice@aegis.local", "ALICE@aegis.local", True) is False
    assert check_separation_of_duties("alice@aegis.local", "alice@aegis.local", False) is True
    assert check_separation_of_duties("", "bob@aegis.local", True) is False
