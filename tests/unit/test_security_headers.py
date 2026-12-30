"""Unit tests for defensive HTTP security headers middleware."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_endpoint_includes_security_headers(async_client: AsyncClient) -> None:
    """Verify defensive security headers are present on health responses."""
    response = await async_client.get("/healthz/liveness")
    assert response.status_code == 200
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
    assert response.headers.get("referrer-policy") == "strict-origin-when-cross-origin"


@pytest.mark.asyncio
async def test_unauthenticated_api_error_includes_security_headers(async_client: AsyncClient) -> None:
    """Verify 401/403 API error responses still carry defensive security headers."""
    response = await async_client.get("/api/v1/siem/alerts")
    assert response.status_code in (401, 403)
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
    assert response.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
