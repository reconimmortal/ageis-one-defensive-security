"""Integration tests for Health & Liveness Endpoints."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_liveness_endpoint(async_client: AsyncClient):
    """Verify /healthz/liveness returns 200 OK with runtime diagnostics."""
    response = await async_client.get("/healthz/liveness")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "alive"
    assert "uptime_seconds" in data
    assert data["version"] == "0.1.0-alpha.3"


@pytest.mark.asyncio
async def test_readiness_endpoint(async_client: AsyncClient):
    """Verify /healthz/readiness tests database responsiveness."""
    response = await async_client.get("/healthz/readiness")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ready"
    assert data["database"] == "connected"


@pytest.mark.asyncio
async def test_detailed_health_endpoint(async_client: AsyncClient):
    """Verify /api/v1/health returns complete component status."""
    response = await async_client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["platform"] == "AEGIS ONE"
    assert data["status"] == "healthy"
    assert data["components"]["api_gateway"] == "healthy"
    assert data["components"]["human_in_the_loop_gate"] == "active"
