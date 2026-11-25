"""Integration tests for Authentication & Authorization Endpoints."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.db.migrations.manager import migration_manager
from backend.app.main import create_application
from backend.app.services.iam_service import iam_service

TEST_ADMIN_EMAIL = "test-owner@aegis-one.com"
TEST_ADMIN_PASSWORD = "AegisTestOwner2026!#99"


@pytest_asyncio.fixture
async def isolated_auth_client(monkeypatch):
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


@pytest.mark.asyncio
async def test_login_success(isolated_auth_client: AsyncClient):
    """Verify successful login returns valid JWT bearer token."""
    response = await isolated_auth_client.post(
        "/api/v1/auth/login",
        json={"email": TEST_ADMIN_EMAIL, "password": TEST_ADMIN_PASSWORD},
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert "Platform Owner" in data["roles"]


@pytest.mark.asyncio
async def test_login_invalid_password(isolated_auth_client: AsyncClient):
    """Verify invalid password returns HTTP 401 Unauthorized."""
    response = await isolated_auth_client.post(
        "/api/v1/auth/login",
        json={"email": TEST_ADMIN_EMAIL, "password": "WrongPassword123!"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["status"] == 401
    assert data["error_code"] == "UNAUTHORIZED"


@pytest.mark.asyncio
async def test_get_current_user_profile(isolated_auth_client: AsyncClient):
    """Verify protected /api/v1/auth/me endpoint returns user profile."""
    # 1. Login to obtain access token
    login_resp = await isolated_auth_client.post(
        "/api/v1/auth/login",
        json={"email": TEST_ADMIN_EMAIL, "password": TEST_ADMIN_PASSWORD},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    # 2. Query /api/v1/auth/me with Bearer token
    headers = {"Authorization": f"Bearer {token}"}
    profile_resp = await isolated_auth_client.get("/api/v1/auth/me", headers=headers)
    assert profile_resp.status_code == 200
    profile = profile_resp.json()
    assert profile["email"] == TEST_ADMIN_EMAIL
    assert "Platform Owner" in profile["roles"]


@pytest.mark.asyncio
async def test_protected_route_without_token_rejected(isolated_auth_client: AsyncClient):
    """Verify unauthenticated request to /api/v1/auth/me is rejected with 401."""
    response = await isolated_auth_client.get("/api/v1/auth/me")
    assert response.status_code == 401
