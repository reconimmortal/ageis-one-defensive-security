"""Integration tests for Authentication & Authorization Endpoints."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_login_success(async_client: AsyncClient):
    """Verify successful login returns valid JWT bearer token."""
    response = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegis-one.com", "password": "AegisSecureAdmin2026!"},
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert "Platform Owner" in data["roles"]


@pytest.mark.asyncio
async def test_login_invalid_password(async_client: AsyncClient):
    """Verify invalid password returns HTTP 401 Unauthorized."""
    response = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegis-one.com", "password": "WrongPassword123!"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["status"] == 401
    assert data["error_code"] == "UNAUTHORIZED"


@pytest.mark.asyncio
async def test_get_current_user_profile(async_client: AsyncClient):
    """Verify protected /api/v1/auth/me endpoint returns user profile."""
    # 1. Login to obtain access token
    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegis-one.com", "password": "AegisSecureAdmin2026!"},
    )
    token = login_resp.json()["access_token"]

    # 2. Query /api/v1/auth/me with Bearer token
    headers = {"Authorization": f"Bearer {token}"}
    profile_resp = await async_client.get("/api/v1/auth/me", headers=headers)
    assert profile_resp.status_code == 200
    profile = profile_resp.json()
    assert profile["email"] == "admin@aegis-one.com"
    assert "Platform Owner" in profile["roles"]


@pytest.mark.asyncio
async def test_protected_route_without_token_rejected(async_client: AsyncClient):
    """Verify unauthenticated request to /api/v1/auth/me is rejected with 401."""
    response = await async_client.get("/api/v1/auth/me")
    assert response.status_code == 401
