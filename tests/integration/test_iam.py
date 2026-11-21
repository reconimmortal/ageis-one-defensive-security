"""Integration tests for Identity, Authentication & Access Control (IAM) API."""

import pytest
from httpx import AsyncClient

from backend.app.core.rbac import RoleName


@pytest.mark.asyncio
async def test_user_registration_enforces_password_policy(async_client: AsyncClient):
    """Verify registration rejects weak passwords and accepts compliant passwords."""
    # 1. Weak password rejected (too short)
    weak_resp = await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst.new@aegis-one.com",
            "password": "short",
            "organization_id": "org-00000000-0000-0000-0000-000000000001",
        },
    )
    assert weak_resp.status_code == 400
    assert "at least 12 characters" in weak_resp.json()["detail"]

    # 2. Compliant password accepted
    strong_resp = await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst.valid@aegis-one.com",
            "password": "AegisDefense2026!#Valid",
            "organization_id": "org-00000000-0000-0000-0000-000000000001",
            "roles": [RoleName.SECURITY_ANALYST],
        },
    )
    assert strong_resp.status_code == 201
    assert "registered successfully" in strong_resp.json()["message"]


@pytest.mark.asyncio
async def test_account_lockout_after_consecutive_failures(async_client: AsyncClient):
    """Verify 5 consecutive failed login attempts locks account for 15 minutes."""
    # Register test target user
    test_email = "lockout.target@aegis-one.com"
    await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": test_email,
            "password": "AegisDefense2026!#Lockout",
            "organization_id": "org-00000000-0000-0000-0000-000000000001",
        },
    )

    # Execute 5 failed logins
    for attempt in range(1, 6):
        resp = await async_client.post(
            "/api/v1/auth/login",
            json={"email": test_email, "password": "WrongPassword123!"},
        )
        if attempt < 5:
            assert resp.status_code == 401
        else:
            # 5th attempt triggers lockout
            assert resp.status_code == 401 or resp.status_code == 403
            assert "locked" in resp.json()["detail"].lower()

    # 6th attempt while locked returns HTTP 403 Forbidden
    locked_resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": test_email, "password": "AegisDefense2026!#Lockout"},
    )
    assert locked_resp.status_code == 403
    assert "locked" in locked_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_refresh_token_rotation_and_reuse_defense(async_client: AsyncClient):
    """Verify refresh tokens rotate and token reuse revokes the token family."""
    # Login as admin
    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegis-one.com", "password": "AegisSecureAdmin2026!"},
    )
    assert login_resp.status_code == 200
    refresh_1 = login_resp.json()["refresh_token"]

    # 1. Rotate refresh token once
    rot_resp = await async_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_1},
    )
    assert rot_resp.status_code == 200
    refresh_2 = rot_resp.json()["refresh_token"]
    assert refresh_2 != refresh_1

    # 2. Adversary replays old refresh_1 (reuse attack)
    replay_resp = await async_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_1},
    )
    assert replay_resp.status_code == 401
    assert "reuse detected" in replay_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_logout_revokes_access_token(async_client: AsyncClient):
    """Verify calling logout immediately revokes the access token."""
    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegis-one.com", "password": "AegisSecureAdmin2026!"},
    )
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify token works
    me_resp = await async_client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200

    # Logout
    logout_resp = await async_client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Token is now revoked; subsequent request rejected
    revoked_resp = await async_client.get("/api/v1/auth/me", headers=headers)
    assert revoked_resp.status_code == 401
    assert "revoked" in revoked_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_password_reset_lifecycle(async_client: AsyncClient):
    """Verify password reset token generation and consumption."""
    email = "reset.test@aegis-one.com"
    old_pwd = "AegisDefense2026!#OldPass"
    new_pwd = "AegisDefense2026!#NewPass"

    await async_client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": old_pwd, "organization_id": "org-01"},
    )

    from backend.app.services.iam_service import iam_service
    token = iam_service.request_password_reset(email)
    assert len(token) > 20

    # Confirm password reset
    confirm_resp = await async_client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": token, "new_password": new_pwd},
    )
    assert confirm_resp.status_code == 200

    # Old password no longer works
    old_login = await async_client.post(
        "/api/v1/auth/login", json={"email": email, "password": old_pwd}
    )
    assert old_login.status_code == 401

    # New password succeeds
    new_login = await async_client.post(
        "/api/v1/auth/login", json={"email": email, "password": new_pwd}
    )
    assert new_login.status_code == 200


@pytest.mark.asyncio
async def test_rbac_endpoint_permission_enforcement(async_client: AsyncClient):
    """Verify backend RBAC enforces granular permissions and prevents privilege escalation."""
    # Register Security Analyst (has audit:read, lacks policies:manage)
    analyst_email = "analyst.rbac@aegis-one.com"
    await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": analyst_email,
            "password": "AegisDefense2026!#Analyst",
            "organization_id": "org-01",
            "roles": [RoleName.SECURITY_ANALYST],
        },
    )
    analyst_login = await async_client.post(
        "/api/v1/auth/login",
        json={"email": analyst_email, "password": "AegisDefense2026!#Analyst"},
    )
    analyst_token = analyst_login.json()["access_token"]
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # 1. Analyst CAN access /api/v1/admin/audit-logs (has audit:read)
    audit_resp = await async_client.get("/api/v1/admin/audit-logs", headers=analyst_headers)
    assert audit_resp.status_code == 200
    assert audit_resp.json()["total_entries"] >= 1

    # 2. Analyst CAN verify audit chain
    verify_resp = await async_client.get("/api/v1/admin/audit-logs/verify-chain", headers=analyst_headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["is_valid"] is True

    # 3. Analyst CANNOT create security policies (lacks policies:manage) -> 403 Forbidden
    policy_resp = await async_client.post(
        "/api/v1/admin/policies",
        headers=analyst_headers,
        json={"name": "TestPolicy", "description": "FIM", "rules": {}},
    )
    assert policy_resp.status_code == 403
    assert "insufficient privileges" in policy_resp.json()["detail"].lower()

    # 4. Platform Owner CAN create policies
    owner_login = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegis-one.com", "password": "AegisSecureAdmin2026!"},
    )
    owner_token = owner_login.json()["access_token"]
    owner_headers = {"Authorization": f"Bearer {owner_token}"}

    owner_policy = await async_client.post(
        "/api/v1/admin/policies",
        headers=owner_headers,
        json={"name": "ZeroTrustBaseline", "description": "Global baseline", "rules": {}},
    )
    assert owner_policy.status_code == 200
    assert owner_policy.json()["status"] == "created"
