"""Integration tests for Identity, Authentication & Access Control (IAM) API."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.core.rbac import RoleName
from backend.app.db.migrations.manager import migration_manager
from backend.app.main import create_application
from backend.app.services.iam_service import iam_service

SYSTEM_TENANT_ID = "org-00000000-0000-0000-0000-000000000001"
TEST_ADMIN_EMAIL = "test-owner@aegis-one.com"
TEST_ADMIN_PASSWORD = "AegisTestOwner2026!#99"


@pytest_asyncio.fixture
async def isolated_iam_client(monkeypatch):
    """Provide an isolated FastAPI client with a fresh in-memory SQLite DB and bootstrapped admin."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    await migration_manager.apply_phase10b_migration(engine)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr("backend.app.core.middleware.AsyncSessionLocal", factory)
    monkeypatch.setattr(iam_service, "_session_factory", factory)
    monkeypatch.setattr(iam_service, "_reset_tokens", {})

    ok, msg, _ = await iam_service.bootstrap_admin(
        email=TEST_ADMIN_EMAIL,
        password=TEST_ADMIN_PASSWORD,
    )
    assert ok, msg

    app = create_application()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        try:
            yield client
        finally:
            await engine.dispose()


@pytest_asyncio.fixture
async def admin_headers(isolated_iam_client: AsyncClient):
    """Authenticate as the bootstrapped Platform Owner."""
    login_resp = await isolated_iam_client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": TEST_ADMIN_EMAIL, "password": TEST_ADMIN_PASSWORD},
    )
    assert login_resp.status_code == 200
    return {"Authorization": f"Bearer {login_resp.json()['access_token']}"}


@pytest.mark.asyncio
async def test_user_registration_enforces_password_policy(isolated_iam_client: AsyncClient, admin_headers):
    """Verify registration rejects weak passwords and accepts compliant passwords."""
    # 1. Weak password rejected (too short)
    weak_resp = await isolated_iam_client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "email": "analyst.new@aegis-one.com",
            "password": "short",
            "organization_id": SYSTEM_TENANT_ID,
        },
    )
    assert weak_resp.status_code == 400
    assert "at least 12 characters" in weak_resp.json()["detail"]

    # 2. Compliant password accepted
    strong_resp = await isolated_iam_client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "email": "analyst.valid@aegis-one.com",
            "password": "AegisDefense2026!#Valid",
            "organization_id": SYSTEM_TENANT_ID,
            "roles": [RoleName.SECURITY_ANALYST],
        },
    )
    assert strong_resp.status_code == 201
    assert "registered successfully" in strong_resp.json()["message"]


@pytest.mark.asyncio
async def test_account_lockout_after_consecutive_failures(isolated_iam_client: AsyncClient, admin_headers):
    """Verify 5 consecutive failed login attempts locks account for 15 minutes."""
    test_email = "lockout.target@aegis-one.com"
    reg_resp = await isolated_iam_client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "email": test_email,
            "password": "AegisDefense2026!#Lockout",
            "organization_id": SYSTEM_TENANT_ID,
        },
    )
    assert reg_resp.status_code == 201

    # Execute 5 failed logins
    for attempt in range(1, 6):
        resp = await isolated_iam_client.post(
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
    locked_resp = await isolated_iam_client.post(
        "/api/v1/auth/login",
        json={"email": test_email, "password": "AegisDefense2026!#Lockout"},
    )
    assert locked_resp.status_code == 403
    assert "locked" in locked_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_refresh_token_rotation_and_reuse_defense(isolated_iam_client: AsyncClient):
    """Verify refresh tokens rotate and token reuse revokes the token family."""
    login_resp = await isolated_iam_client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": TEST_ADMIN_EMAIL, "password": TEST_ADMIN_PASSWORD},
    )
    assert login_resp.status_code == 200
    refresh_1 = login_resp.json()["refresh_token"]
    assert refresh_1 is not None

    # 1. Rotate refresh token once
    rot_resp = await isolated_iam_client.post(
        "/api/v1/auth/refresh",
        headers={"X-AEGIS-Client": "api"},
        json={"refresh_token": refresh_1},
    )
    assert rot_resp.status_code == 200
    refresh_2 = rot_resp.json()["refresh_token"]
    assert refresh_2 != refresh_1

    # 2. Adversary replays old refresh_1 (reuse attack)
    replay_resp = await isolated_iam_client.post(
        "/api/v1/auth/refresh",
        headers={"X-AEGIS-Client": "api"},
        json={"refresh_token": refresh_1},
    )
    assert replay_resp.status_code == 401
    assert "reuse detected" in replay_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_logout_revokes_access_token(isolated_iam_client: AsyncClient):
    """Verify calling logout immediately revokes the access token."""
    login_resp = await isolated_iam_client.post(
        "/api/v1/auth/login",
        json={"email": TEST_ADMIN_EMAIL, "password": TEST_ADMIN_PASSWORD},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify token works
    me_resp = await isolated_iam_client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200

    # Logout
    logout_resp = await isolated_iam_client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Token is now revoked; subsequent request rejected
    revoked_resp = await isolated_iam_client.get("/api/v1/auth/me", headers=headers)
    assert revoked_resp.status_code == 401
    assert "revoked" in revoked_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_password_reset_lifecycle(isolated_iam_client: AsyncClient, admin_headers):
    """Verify password reset token generation and consumption."""
    email = "reset.test@aegis-one.com"
    old_pwd = "AegisDefense2026!#OldPass"
    new_pwd = "AegisDefense2026!#NewPass"

    reg_resp = await isolated_iam_client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={"email": email, "password": old_pwd, "organization_id": SYSTEM_TENANT_ID},
    )
    assert reg_resp.status_code == 201

    token = await iam_service.request_password_reset(email)
    assert len(token) > 20

    # Confirm password reset
    confirm_resp = await isolated_iam_client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": token, "new_password": new_pwd},
    )
    assert confirm_resp.status_code == 200

    # Old password no longer works
    old_login = await isolated_iam_client.post(
        "/api/v1/auth/login", json={"email": email, "password": old_pwd}
    )
    assert old_login.status_code == 401

    # New password succeeds
    new_login = await isolated_iam_client.post(
        "/api/v1/auth/login", json={"email": email, "password": new_pwd}
    )
    assert new_login.status_code == 200


@pytest.mark.asyncio
async def test_rbac_endpoint_permission_enforcement(isolated_iam_client: AsyncClient, admin_headers):
    """Verify backend RBAC enforces granular permissions and prevents privilege escalation."""
    # Register Security Analyst (has audit:read, lacks policies:manage)
    analyst_email = "analyst.rbac@aegis-one.com"
    reg_resp = await isolated_iam_client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "email": analyst_email,
            "password": "AegisDefense2026!#Analyst",
            "organization_id": SYSTEM_TENANT_ID,
            "roles": [RoleName.SECURITY_ANALYST],
        },
    )
    assert reg_resp.status_code == 201
    analyst_login = await isolated_iam_client.post(
        "/api/v1/auth/login",
        json={"email": analyst_email, "password": "AegisDefense2026!#Analyst"},
    )
    assert analyst_login.status_code == 200
    analyst_token = analyst_login.json()["access_token"]
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # 1. Analyst CAN access /api/v1/admin/audit-logs (has audit:read)
    audit_resp = await isolated_iam_client.get("/api/v1/admin/audit-logs", headers=analyst_headers)
    assert audit_resp.status_code == 200
    assert audit_resp.json()["total_entries"] >= 1

    # 2. Analyst CAN verify audit chain
    verify_resp = await isolated_iam_client.get("/api/v1/admin/audit-logs/verify-chain", headers=analyst_headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["is_valid"] is True

    # 3. Analyst CANNOT create security policies (lacks policies:manage) -> 403 Forbidden
    policy_resp = await isolated_iam_client.post(
        "/api/v1/admin/policies",
        headers=analyst_headers,
        json={"name": "TestPolicy", "description": "FIM", "rules": {}},
    )
    assert policy_resp.status_code == 403
    assert "insufficient privileges" in policy_resp.json()["detail"].lower()

    # 4. Platform Owner CAN create policies
    owner_policy = await isolated_iam_client.post(
        "/api/v1/admin/policies",
        headers=admin_headers,
        json={"name": "ZeroTrustBaseline", "description": "Global baseline", "rules": {}},
    )
    assert owner_policy.status_code == 200
    assert owner_policy.json()["status"] == "created"
